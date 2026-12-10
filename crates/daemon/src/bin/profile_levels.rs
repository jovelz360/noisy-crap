#[cfg(any(target_os = "windows", target_os = "linux"))]
mod bench_runner {
    use std::time::{Duration, Instant};

    use noisy_crap_core::PlatformBackend;
    use noisy_crap_daemon::config_store::ConfigStore;
    use noisy_crap_daemon::policy::DaemonController;
    use noisy_crap_ipc::{
        decode_chaff_frame, decode_frame, encode_frame, encode_real_frame, DecodedChaffFrame,
        DecoyScope, EmShieldConfig, IpcEnvelope, IpcMessage, IpcRequest, OverlayTargetMode,
        SecurityLevel, SecurityMode, ServerlessMorphConfig, TrafficMorphConfig, TrafficMorphMode,
        DEFAULT_BUCKETS,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[cfg(target_os = "windows")]
    fn read_process_cpu_100ns() -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

        // SAFETY: GetCurrentProcess() returns pseudo-handle; FILETIME structs are zero-initialized.
        unsafe {
            let mut creation: FILETIME = std::mem::zeroed();
            let mut exit: FILETIME = std::mem::zeroed();
            let mut kernel: FILETIME = std::mem::zeroed();
            let mut user: FILETIME = std::mem::zeroed();
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) == 0
            {
                return None;
            }
            let k = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
            let u = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
            Some(k.saturating_add(u))
        }
    }

    #[cfg(target_os = "linux")]
    fn read_process_cpu_100ns() -> Option<u64> {
        let raw = std::fs::read_to_string("/proc/self/stat").ok()?;
        noisy_crap_daemon::policy::parse_proc_stat_cpu_100ns(&raw, 100)
    }

    #[cfg(target_os = "windows")]
    fn read_process_ram_mb() -> f64 {
        use std::mem::size_of;
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: GetCurrentProcess() returns pseudo-handle; PMC struct has valid cb size.
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)
            } else {
                0.0
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn read_process_ram_mb() -> f64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|raw| noisy_crap_daemon::policy::parse_proc_status_vmrss_mb(&raw))
            .map(|v| v as f64)
            .unwrap_or(0.0)
    }

    struct LevelSample {
        name: &'static str,
        cpu_pct: f64,
        ram_mb: f64,
        overlay_active: bool,
        overlay_fps: f32,
        bus_masking_active: bool,
        bus_masking_cpu_pct: f32,
        chaff_packets: u64,
    }

    async fn measure_level(
        controller: &DaemonController,
        name: &'static str,
        window: Duration,
    ) -> LevelSample {
        tokio::time::sleep(Duration::from_millis(300)).await;

        let cpu_start = read_process_cpu_100ns().unwrap_or(0);
        let wall_start = Instant::now();

        let mut elapsed = Duration::ZERO;
        while elapsed < window {
            let step = Duration::from_millis(500).min(window.saturating_sub(elapsed));
            tokio::time::sleep(step).await;
            controller.reconcile().await;
            elapsed = wall_start.elapsed();
        }

        let wall_secs = wall_start.elapsed().as_secs_f64().max(0.001);
        let cpu_end = read_process_cpu_100ns().unwrap_or(cpu_start);
        let cpu_secs = (cpu_end.saturating_sub(cpu_start)) as f64 / 10_000_000.0;
        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let cpu_pct = ((cpu_secs / (wall_secs * logical_cpus)) * 100.0).clamp(0.0, 100.0);
        let ram_mb = read_process_ram_mb();
        let snap = controller.snapshot().await;

        LevelSample {
            name,
            cpu_pct,
            ram_mb,
            overlay_active: snap.telemetry.em_shield.overlay_active,
            overlay_fps: snap.telemetry.em_shield.overlay_fps,
            bus_masking_active: snap.telemetry.em_shield.bus_masking_active,
            bus_masking_cpu_pct: snap.telemetry.em_shield.bus_masking_cpu_percent,
            chaff_packets: snap.telemetry.traffic_morph.chaff_packets_total,
        }
    }

    fn build_sample_tls_client_hello_ipv4_tcp(
        ip_csum_fn: fn(&[u8]) -> u16,
        tcp_csum_fn: fn([u8; 4], [u8; 4], &[u8]) -> u16,
    ) -> Vec<u8> {
        let mut extensions = Vec::new();
        let sni_host = b"example.com";
        let mut sni_data = Vec::new();
        let list_len = (1 + 2 + sni_host.len()) as u16;
        sni_data.extend_from_slice(&list_len.to_be_bytes());
        sni_data.push(0x00);
        sni_data.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(sni_host);
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&[0xAA; 32]);
        ch_body.push(0);
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1);
        ch_body.push(0);
        ch_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len_bytes = (ch_body.len() as u32).to_be_bytes();
        handshake.extend_from_slice(&len_bytes[1..4]);
        handshake.extend_from_slice(&ch_body);

        let mut tls_record = Vec::new();
        tls_record.push(0x16);
        tls_record.extend_from_slice(&[0x03, 0x01]);
        tls_record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        tls_record.extend_from_slice(&handshake);

        let mut pkt = vec![0u8; 20 + 20 + tls_record.len()];
        let total_len = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let ip_csum = ip_csum_fn(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(&tls_record);
        let tcp_csum = tcp_csum_fn([192, 168, 1, 50], [93, 184, 216, 34], &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    pub async fn run_profile(
        banner: &str,
        backend: PlatformBackend,
        dir: std::path::PathBuf,
        pad_fn: fn(&[u8], usize) -> Option<Vec<u8>>,
        ip_csum_fn: fn(&[u8]) -> u16,
        tcp_csum_fn: fn([u8; 4], [u8; 4], &[u8]) -> u16,
    ) {
        let store = ConfigStore::new(dir.join("config.json"));
        let controller = DaemonController::new(backend, store);
        controller.initialize().await;

        let window = Duration::from_millis(2500);

        controller
            .set_security_mode(SecurityMode::ManualOverride(SecurityLevel::Level0Dormant))
            .await
            .unwrap();
        let s0 = measure_level(&controller, "Level 0 (Dormant)", window).await;

        controller
            .set_security_mode(SecurityMode::ManualOverride(
                SecurityLevel::Level1PublicShield,
            ))
            .await
            .unwrap();
        let s1 = measure_level(&controller, "Level 1 (Public Shield)", window).await;

        controller
            .update_em_config(EmShieldConfig {
                target_mode: OverlayTargetMode::FullDisplay,
                lsb_dithering_enabled: true,
                lsb_dithering_bits: 1,
                lsb_intensity: 0.75,
                edge_softening_enabled: true,
                edge_softening_strength: 0.35,
                bus_masking_enabled: true,
                bus_masking_intensity: 0.25,
            })
            .await
            .unwrap();
        controller
            .update_traffic_config(TrafficMorphConfig {
                enabled: true,
                mode: TrafficMorphMode::ServerlessFallback,
                bandwidth_cap_kbps: 256,
                vps_peer: None,
                serverless: ServerlessMorphConfig {
                    tls_record_padding: true,
                    local_decoy_noise: true,
                    decoy_scope: DecoyScope::LanDummyBursts,
                },
            })
            .await
            .unwrap();
        controller
            .set_security_mode(SecurityMode::ManualOverride(
                SecurityLevel::Level2PhantomMode,
            ))
            .await
            .unwrap();
        let s2 = measure_level(&controller, "Level 2 (Phantom Mode)", window).await;

        controller.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);

        let iters = 10_000usize;
        let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
        let sample_payload = vec![0xAB; 180];

        let t_chaff = Instant::now();
        let mut encoded_ok = 0usize;
        for _ in 0..iters {
            let frame = encode_real_frame(&sample_payload, &DEFAULT_BUCKETS, &mut rng).unwrap();
            let decoded = decode_chaff_frame(&frame).unwrap();
            if let DecodedChaffFrame::Real(payload) = decoded {
                encoded_ok += payload.len();
            }
        }
        let chaff_ms = t_chaff.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(encoded_ok, iters * sample_payload.len());

        let tls_pkt = build_sample_tls_client_hello_ipv4_tcp(ip_csum_fn, tcp_csum_fn);
        let t_tls = Instant::now();
        let mut padded_ok = 0usize;
        for _ in 0..iters {
            let padded = pad_fn(&tls_pkt, 512).unwrap();
            padded_ok += padded.len();
        }
        let tls_ms = t_tls.elapsed().as_secs_f64() * 1000.0;
        assert!(padded_ok >= iters * tls_pkt.len());

        let ipc_env = IpcEnvelope::new(99, IpcMessage::Request(IpcRequest::GetSnapshot));
        let t_ipc = Instant::now();
        let mut ipc_ok = 0usize;
        for _ in 0..iters {
            let wire = encode_frame(&ipc_env).unwrap();
            let (decoded, used) = decode_frame(&wire).unwrap();
            assert_eq!(decoded.id, 99);
            ipc_ok += used;
        }
        let ipc_ms = t_ipc.elapsed().as_secs_f64() * 1000.0;
        assert!(ipc_ok > 0);

        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        println!("{banner}");
        println!("Logical CPUs: {logical_cpus}, Steady-state window: 2500 ms");
        println!("---");
        for s in [&s0, &s1, &s2] {
            println!(
                "{}: CPU={:.3}% | RAM={:.2} MB | OverlayActive={} ({:.1} FPS) | BusMaskingActive={} ({:.2}% worker) | ChaffPkts={}",
                s.name,
                s.cpu_pct,
                s.ram_mb,
                s.overlay_active,
                s.overlay_fps,
                s.bus_masking_active,
                s.bus_masking_cpu_pct,
                s.chaff_packets
            );
        }
        println!("---");
        println!(
            "Micro-benchmark ({iters} iters) Mode A Chaff Encode+Decode (512B/1400B): {:.2} ms ({:.2} us/op)",
            chaff_ms,
            (chaff_ms * 1000.0) / iters as f64
        );
        println!(
            "Micro-benchmark ({iters} iters) Mode B RFC 7685 TLS ClientHello Padding (512B): {:.2} ms ({:.2} us/op)",
            tls_ms,
            (tls_ms * 1000.0) / iters as f64
        );
        println!(
            "Micro-benchmark ({iters} iters) IPC Envelope Encode+Decode: {:.2} ms ({:.2} us/op)",
            ipc_ms,
            (ipc_ms * 1000.0) / iters as f64
        );

        assert!(
            s0.cpu_pct < 0.5,
            "Level 0 CPU {:.3}% exceeded < 0.5% target",
            s0.cpu_pct
        );
        assert!(
            s1.cpu_pct <= 1.5,
            "Level 1 CPU {:.3}% exceeded ~1% (<= 1.5%) target",
            s1.cpu_pct
        );
        assert!(
            s2.cpu_pct < 10.0,
            "Level 2 CPU {:.3}% exceeded < 10.0% target",
            s2.cpu_pct
        );
    }
}

#[cfg(target_os = "windows")]
#[tokio::main]
async fn main() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use noisy_crap_core::PlatformBackend;
    use noisy_crap_win::traffic::tls_padding::{
        compute_ipv4_checksum, compute_tcp_checksum, pad_tls_client_hello_packet,
    };
    use noisy_crap_win::{
        WinBluetoothGuard, WinEmShield, WinRfController, WinTrafficMorpher, WinWindowWatcher,
    };
    use tokio::net::UdpSocket;

    let dir = std::env::temp_dir().join(format!("noisy-crap-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decoy_sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback decoy sink");
    let sink_addr: SocketAddr = decoy_sink.local_addr().unwrap();

    let backend = PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::new_test_safe()),
        traffic_morpher: Arc::new(WinTrafficMorpher::new_test_safe(Some(sink_addr))),
        bluetooth_guard: Arc::new(WinBluetoothGuard::new_test_safe()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    };

    bench_runner::run_profile(
        "Zero-Silhouette (Noisy Crap) Windows Release 1 Benchmark Report",
        backend,
        dir,
        pad_tls_client_hello_packet,
        compute_ipv4_checksum,
        compute_tcp_checksum,
    )
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use noisy_crap_core::PlatformBackend;
    use noisy_crap_linux::traffic::nfqueue::{
        compute_ipv4_checksum, compute_tcp_checksum, pad_tls_client_hello_packet,
    };
    use noisy_crap_linux::{
        LinuxBluetoothGuard, LinuxEmShield, LinuxRfController, LinuxTrafficMorpher,
        LinuxWindowWatcher,
    };
    use tokio::net::UdpSocket;

    let dir = std::env::temp_dir().join(format!("noisy-crap-linux-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decoy_sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback decoy sink");
    let sink_addr: SocketAddr = decoy_sink.local_addr().unwrap();

    let backend = PlatformBackend {
        os_name: "linux".to_string(),
        em_shield: Arc::new(LinuxEmShield::default()),
        rf_controller: Arc::new(LinuxRfController::new_test_safe()),
        traffic_morpher: Arc::new(LinuxTrafficMorpher::new_test_safe(Some(sink_addr))),
        bluetooth_guard: Arc::new(LinuxBluetoothGuard::new_test_safe()),
        window_watcher: Arc::new(LinuxWindowWatcher::new_passive()),
    };

    bench_runner::run_profile(
        "Zero-Silhouette (Noisy Crap) Linux Release 2 Benchmark Report",
        backend,
        dir,
        pad_tls_client_hello_packet,
        compute_ipv4_checksum,
        compute_tcp_checksum,
    )
    .await;
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn main() {
    eprintln!("noisy-crap-bench supports Windows and Linux targets.");
}
