use std::sync::atomic::{AtomicUsize, Ordering};

use noisy_crap_daemon::policy::{
    check_encryption_alert, evaluate_desired_state, matches_sensitive_rule, mcs_downshift_detected,
    select_tx_power_dbm, select_tx_power_dbm_guarded, select_tx_power_step,
    select_tx_power_step_guarded, TxLinkHealth, SAFE_MIN_TX_DBM,
};
use noisy_crap_ipc::{
    ActiveWindowInfo, AlertSeverity, AppConfig, PowerStep, SecurityLevel, SecurityMode,
    SensitiveAppRule, TransitionReason, WifiEncryption, WifiMetrics, WindowRect,
};

static ULTIMATE_SEQ: AtomicUsize = AtomicUsize::new(1);

#[cfg(any(target_os = "windows", unix))]
mod ultimate_ipc_runner {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use noisy_crap_core::PlatformBackend;
    use noisy_crap_daemon::config_store::ConfigStore;
    use noisy_crap_daemon::ipc_server::run_ipc_server;
    use noisy_crap_daemon::policy::DaemonController;
    use noisy_crap_ipc::{
        decode_frame, encode_frame, BluetoothConfig, BluetoothRadioState, DecoyScope, EmShieldConfig,
        IpcEnvelope, IpcErrorCode, IpcEvent, IpcMessage, IpcRequest, IpcResponse,
        OverlayTargetMode, SecurityLevel, SecurityMode, SensitiveAppRule, ServerlessMorphConfig,
        TrafficMorphConfig, TrafficMorphMode, WifiBandPreference, WifiConfig, PROTOCOL_VERSION,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::sync::watch;

    async fn read_envelope<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> IpcEnvelope {
        loop {
            if !buf.is_empty() {
                match decode_frame(buf) {
                    Ok((env, consumed)) => {
                        buf.drain(..consumed);
                        return env;
                    }
                    Err(noisy_crap_ipc::CodecError::IncompleteFrame) => {}
                    Err(err) => panic!("invalid IPC frame in ultimate test: {err}"),
                }
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await.expect("read IPC stream");
            assert!(n > 0, "IPC stream closed unexpectedly");
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn send_req<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        buf: &mut Vec<u8>,
        id: u64,
        req: IpcRequest,
    ) -> (IpcResponse, Vec<IpcEvent>) {
        let frame = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(req))).unwrap();
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();

        let mut events = Vec::new();
        loop {
            let env = tokio::time::timeout(Duration::from_secs(5), read_envelope(stream, buf))
                .await
                .expect("timed out waiting for IPC response");
            match env.payload {
                IpcMessage::Response(resp) if env.id == id => return (resp, events),
                IpcMessage::Event(ev) => events.push(ev),
                other => panic!("unexpected IPC envelope: {other:?}"),
            }
        }
    }

    pub async fn verify_all_ipc_controls<S: AsyncRead + AsyncWrite + Unpin>(
        controller: Arc<DaemonController>,
        mut stream: S,
        sd_tx: watch::Sender<bool>,
        server_task: tokio::task::JoinHandle<std::io::Result<()>>,
        dir: PathBuf,
        expected_os: &str,
    ) {
        let mut buf = Vec::new();
        let mut seq = 1u64;
        let mut next_id = || {
            let id = seq;
            seq += 1;
            id
        };

        // 1. Ping & SubscribeEvents
        let (resp, _) = send_req(&mut stream, &mut buf, next_id(), IpcRequest::Ping).await;
        match resp {
            IpcResponse::Pong {
                protocol_version,
                os,
                ..
            } => {
                assert_eq!(protocol_version, PROTOCOL_VERSION);
                assert_eq!(os, expected_os);
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::SubscribeEvents {
                telemetry_interval_ms: 150,
            },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // 2. Security Mode Transitions (Manual Level 0 -> Level 1 -> Level 2 -> AutoContext)
        for level in [
            SecurityLevel::Level0Dormant,
            SecurityLevel::Level1PublicShield,
            SecurityLevel::Level2PhantomMode,
        ] {
            let (resp, _) = send_req(
                &mut stream,
                &mut buf,
                next_id(),
                IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(level)),
            )
            .await;
            assert_eq!(resp, IpcResponse::Ack);

            let snap = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
                .await
                .0
            {
                IpcResponse::Snapshot(s) => s,
                other => panic!("expected Snapshot, got {other:?}"),
            };
            assert_eq!(snap.telemetry.active_level, level);
            assert_eq!(
                snap.telemetry.security_mode,
                SecurityMode::ManualOverride(level)
            );
        }

        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::SetSecurityMode(SecurityMode::AutoContext),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);
        let snap_auto = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert_eq!(snap_auto.config.security_mode, SecurityMode::AutoContext);
        assert_eq!(snap_auto.telemetry.security_mode, SecurityMode::AutoContext);

        // Lock Level 2 to test active EM + Traffic Morphing controls live
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
                SecurityLevel::Level2PhantomMode,
            )),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // 3. EM Shielding Controls (FullDisplay + ActiveSensitiveWindow, 1/2-bit, Edge, Bus Masking)
        let em_off = EmShieldConfig {
            target_mode: OverlayTargetMode::ActiveSensitiveWindow,
            lsb_dithering_enabled: false,
            lsb_dithering_bits: 2,
            lsb_intensity: 0.50,
            edge_softening_enabled: false,
            edge_softening_strength: 0.80,
            bus_masking_enabled: false,
            bus_masking_intensity: 0.40,
        };
        let (resp, _) =
            send_req(&mut stream, &mut buf, next_id(), IpcRequest::UpdateEmConfig(em_off)).await;
        assert_eq!(resp, IpcResponse::Ack);

        let em_full_on = EmShieldConfig {
            target_mode: OverlayTargetMode::FullDisplay,
            lsb_dithering_enabled: true,
            lsb_dithering_bits: 2,
            lsb_intensity: 0.75,
            edge_softening_enabled: true,
            edge_softening_strength: 0.45,
            bus_masking_enabled: true,
            bus_masking_intensity: 0.25,
        };
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::UpdateEmConfig(em_full_on.clone()),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        tokio::time::sleep(Duration::from_millis(350)).await;
        let snap_em = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert!(snap_em.telemetry.em_shield.overlay_active);
        assert!(snap_em.telemetry.em_shield.overlay_fps > 0.0);
        assert_eq!(
            snap_em.telemetry.em_shield.target_mode,
            OverlayTargetMode::FullDisplay
        );
        assert!(snap_em.telemetry.em_shield.lsb_dithering_active);
        assert!(snap_em.telemetry.em_shield.edge_softening_active);
        assert!(snap_em.telemetry.em_shield.bus_masking_active);
        assert_eq!(snap_em.config.em_shield, em_full_on);

        // 4. Wi-Fi RF Footprint Controls (all 3 band locks, toggles, RSSI floor bounds, Trusted SSIDs)
        for band in [
            WifiBandPreference::Band2_4GhzOnly,
            WifiBandPreference::Band5GhzOnly,
            WifiBandPreference::DualBand,
        ] {
            let wifi_cfg = WifiConfig {
                band_preference: band,
                dynamic_tx_power: band != WifiBandPreference::Band2_4GhzOnly,
                probe_suppression: true,
                mac_randomization: true,
                trusted_ssids: vec!["HomeFiber".to_string(), "Office5G".to_string()],
                rssi_floor_dbm: if band == WifiBandPreference::Band5GhzOnly {
                    -68
                } else {
                    -72
                },
            };
            let (resp, _) = send_req(
                &mut stream,
                &mut buf,
                next_id(),
                IpcRequest::UpdateWifiConfig(wifi_cfg),
            )
            .await;
            assert_eq!(resp, IpcResponse::Ack);
        }

        let final_wifi = WifiConfig {
            band_preference: WifiBandPreference::Band5GhzOnly,
            dynamic_tx_power: true,
            probe_suppression: true,
            mac_randomization: true,
            trusted_ssids: vec!["HomeFiber".to_string()],
            rssi_floor_dbm: -68,
        };
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::UpdateWifiConfig(final_wifi.clone()),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let snap_wifi = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert_eq!(snap_wifi.config.wifi, final_wifi);
        assert_eq!(
            snap_wifi.telemetry.wifi.band_preference,
            WifiBandPreference::Band5GhzOnly
        );
        assert!(snap_wifi.telemetry.wifi.probe_suppression_active);
        assert!(snap_wifi.telemetry.wifi.mac_randomization_active);

        // 5. Pillar 3 Traffic Morphing (Mode B all scopes + caps, then Mode A WireGuard .conf + secret isolation)
        for (scope, cap) in [
            (DecoyScope::LanDummyBursts, 64),
            (DecoyScope::CoverHttpsDns, 512),
            (DecoyScope::Both, 2048),
        ] {
            let tm_cfg = TrafficMorphConfig {
                enabled: true,
                mode: TrafficMorphMode::ServerlessFallback,
                bandwidth_cap_kbps: cap,
                vps_peer: None,
                serverless: ServerlessMorphConfig {
                    tls_record_padding: true,
                    local_decoy_noise: true,
                    decoy_scope: scope,
                },
            };
            let (resp, _) = send_req(
                &mut stream,
                &mut buf,
                next_id(),
                IpcRequest::UpdateTrafficConfig(tm_cfg),
            )
            .await;
            assert_eq!(resp, IpcResponse::Ack);
        }

        tokio::time::sleep(Duration::from_millis(320)).await;
        let snap_tm = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert!(snap_tm.telemetry.traffic_morph.active);
        assert_eq!(
            snap_tm.telemetry.traffic_morph.mode,
            TrafficMorphMode::ServerlessFallback
        );
        assert!(
            snap_tm.telemetry.traffic_morph.chaff_packets_total > 0,
            "Mode B decoy engine must emit packets when active at Level 2"
        );

        let dummy_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let dummy_pub = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let valid_conf = format!(
            "[Interface]\nPrivateKey = {dummy_priv}\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = {dummy_pub}\nEndpoint = 203.0.113.10:51820\n"
        );
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::ImportVpsWireGuardConfig {
                conf_text: valid_conf,
            },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // Malformed .conf must return IpcResponse::Error cleanly without crashing
        let (err_resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::ImportVpsWireGuardConfig {
                conf_text: "not a wireguard config".to_string(),
            },
        )
        .await;
        match err_resp {
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            } => {}
            other => panic!("expected InvalidRequest for bad .conf, got {other:?}"),
        }

        let snap_wg = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot after WG import, got {other:?}"),
        };
        let peer = snap_wg
            .config
            .traffic_morph
            .vps_peer
            .as_ref()
            .expect("vps_peer populated");
        assert!(peer.has_private_key);
        assert_eq!(peer.endpoint, "203.0.113.10:51820");
        assert_eq!(peer.client_address_cidr, "10.66.0.2/32");

        // Secret isolation check: private key must never appear in IPC JSON or config.json
        let snap_json = serde_json::to_string(&snap_wg).unwrap();
        assert!(
            !snap_json.contains(dummy_priv),
            "WireGuard PrivateKey leaked in GetSnapshot JSON!"
        );
        let config_disk = std::fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(
            !config_disk.contains(dummy_priv),
            "WireGuard PrivateKey leaked in config.json!"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("vps_peer.wg.key")).unwrap(),
            dummy_priv
        );

        // 6. Bluetooth Guard Controls (all 4 idle timeouts + 60s pairing window)
        for timeout_secs in [60u64, 180, 300, 600] {
            let bt_cfg = BluetoothConfig {
                auto_cloak: true,
                enforce_le_secure_connections: true,
                auto_sleep_idle: timeout_secs != 60,
                idle_timeout_secs: timeout_secs,
            };
            let (resp, _) = send_req(
                &mut stream,
                &mut buf,
                next_id(),
                IpcRequest::UpdateBluetoothConfig(bt_cfg),
            )
            .await;
            assert_eq!(resp, IpcResponse::Ack);
        }

        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::TriggerBluetoothPairing { duration_secs: 60 },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let snap_bt = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert_eq!(
            snap_bt.telemetry.bluetooth.radio_state,
            BluetoothRadioState::PairingWindowOpen
        );
        assert!(snap_bt.telemetry.bluetooth.discoverable);
        assert!(snap_bt
            .telemetry
            .bluetooth
            .pairing_window_remaining_secs
            .is_some());

        // 7. Sensitive App Watchlist CRUD
        let mut rules = snap_bt.config.sensitive_apps.clone();
        assert_eq!(rules.len(), 3);
        rules.push(SensitiveAppRule {
            id: "rule-bank".to_string(),
            process_name: Some("chrome.exe".to_string()),
            title_contains: Some("Bank".to_string()),
            enabled: false,
        });
        rules.push(SensitiveAppRule {
            id: "rule-signal".to_string(),
            process_name: Some("Signal.exe".to_string()),
            title_contains: None,
            enabled: true,
        });
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::UpdateWatchlist(rules.clone()),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // Remove the custom bank rule, keep defaults + Signal
        rules.retain(|r| r.id != "rule-bank");
        let (resp, _) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::UpdateWatchlist(rules.clone()),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // 8. Disarm to Level 0, verify clean teardown & disk persistence across daemon restart
        let (resp, events) = send_req(
            &mut stream,
            &mut buf,
            next_id(),
            IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
                SecurityLevel::Level0Dormant,
            )),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);
        let _ = events;

        let snap_final = match send_req(&mut stream, &mut buf, next_id(), IpcRequest::GetSnapshot)
            .await
            .0
        {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert!(!snap_final.telemetry.em_shield.overlay_active);
        assert!(!snap_final.telemetry.em_shield.bus_masking_active);
        assert!(!snap_final.telemetry.traffic_morph.active);

        controller.shutdown().await;
        let _ = sd_tx.send(true);
        drop(stream);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;

        let reloaded = ConfigStore::new(dir.join("config.json")).load_or_default();
        assert_eq!(reloaded.wifi, final_wifi);
        assert_eq!(reloaded.em_shield, em_full_on);
        assert_eq!(reloaded.sensitive_apps, rules);
        assert_eq!(reloaded.bluetooth.idle_timeout_secs, 600);
        assert!(reloaded.traffic_morph.vps_peer.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    pub fn spawn_daemon(
        dir: &PathBuf,
        endpoint: String,
        backend: PlatformBackend,
    ) -> (
        Arc<DaemonController>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let store = ConfigStore::new(dir.join("config.json"));
        let controller = DaemonController::new(backend, store);
        let (sd_tx, sd_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_ipc_server(endpoint, Arc::clone(&controller), sd_rx));
        (controller, sd_tx, server_task)
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn ultimate_all_ipc_controls_and_persistence() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use noisy_crap_core::PlatformBackend;
    use noisy_crap_win::{
        WinBluetoothGuard, WinEmShield, WinRfController, WinTrafficMorpher, WinWindowWatcher,
    };
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::net::UdpSocket;

    let seq = ULTIMATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let endpoint = format!(r"\\.\pipe\noisy-crap-ultimate-{}-{seq}", std::process::id());
    let dir = std::env::temp_dir().join(format!("noisy-crap-ultimate-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback decoy sink");
    let sink_addr: SocketAddr = sink.local_addr().unwrap();

    let backend = PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::new_test_safe()),
        traffic_morpher: Arc::new(WinTrafficMorpher::new_test_safe(Some(sink_addr))),
        bluetooth_guard: Arc::new(WinBluetoothGuard::new_test_safe()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    };

    let (controller, sd_tx, server_task) =
        ultimate_ipc_runner::spawn_daemon(&dir, endpoint.clone(), backend);
    controller.initialize().await;

    let mut client = None;
    for _ in 0..30 {
        match ClientOptions::new().open(&endpoint) {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    let client = client.expect("connect to Named Pipe");

    ultimate_ipc_runner::verify_all_ipc_controls(
        controller,
        client,
        sd_tx,
        server_task,
        dir,
        "windows",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn ultimate_all_ipc_controls_and_persistence() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use noisy_crap_core::PlatformBackend;
    use noisy_crap_linux::{
        LinuxBluetoothGuard, LinuxEmShield, LinuxRfController, LinuxTrafficMorpher,
        LinuxWindowWatcher,
    };
    use tokio::net::{UdpSocket, UnixStream};

    let seq = ULTIMATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("noisy-crap-uds-ult-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let endpoint = dir.join("daemon.sock").to_string_lossy().to_string();

    let sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback decoy sink");
    let sink_addr: SocketAddr = sink.local_addr().unwrap();

    let backend = PlatformBackend {
        os_name: "linux".to_string(),
        em_shield: Arc::new(LinuxEmShield::default()),
        rf_controller: Arc::new(LinuxRfController::new_test_safe()),
        traffic_morpher: Arc::new(LinuxTrafficMorpher::new_test_safe(Some(sink_addr))),
        bluetooth_guard: Arc::new(LinuxBluetoothGuard::new_test_safe()),
        window_watcher: Arc::new(LinuxWindowWatcher::new_passive()),
    };

    let (controller, sd_tx, server_task) =
        ultimate_ipc_runner::spawn_daemon(&dir, endpoint.clone(), backend);
    controller.initialize().await;

    let mut client = None;
    for _ in 0..40 {
        match UnixStream::connect(&endpoint).await {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let client = client.expect("connect to Unix Domain Socket");

    ultimate_ipc_runner::verify_all_ipc_controls(
        controller,
        client,
        sd_tx,
        server_task,
        dir,
        "linux",
    )
    .await;
}

fn sample_window(process_name: &str, title: &str) -> ActiveWindowInfo {
    ActiveWindowInfo {
        pid: 1234,
        process_name: process_name.to_string(),
        executable_path: None,
        window_title: title.to_string(),
        native_handle: 0,
        rect: WindowRect {
            x: 0,
            y: 0,
            width: 800,
            height: 600,
        },
    }
}

#[test]
fn ultimate_fsm_priority_and_alerts() {
    let proc_only = SensitiveAppRule {
        id: "r1".to_string(),
        process_name: Some("KeePassXC".to_string()),
        title_contains: None,
        enabled: true,
    };
    let title_only = SensitiveAppRule {
        id: "r2".to_string(),
        process_name: None,
        title_contains: Some("bank".to_string()),
        enabled: true,
    };
    let both = SensitiveAppRule {
        id: "r3".to_string(),
        process_name: Some("chrome.exe".to_string()),
        title_contains: Some("vault".to_string()),
        enabled: true,
    };
    let disabled = SensitiveAppRule {
        id: "r4".to_string(),
        process_name: Some("notepad.exe".to_string()),
        title_contains: None,
        enabled: false,
    };

    assert!(matches_sensitive_rule(
        &sample_window("keepassxc.exe", "Passwords"),
        &proc_only
    ));
    assert!(matches_sensitive_rule(
        &sample_window("firefox.exe", "My Bank Login"),
        &title_only
    ));
    assert!(matches_sensitive_rule(
        &sample_window("CHROME", "Private Vault"),
        &both
    ));
    assert!(!matches_sensitive_rule(
        &sample_window("chrome.exe", "News"),
        &both
    ));
    assert!(!matches_sensitive_rule(
        &sample_window("notepad.exe", "Notes"),
        &disabled
    ));

    let mut cfg = AppConfig::default();
    cfg.wifi.trusted_ssids.push("HomeNet".to_string());

    let trusted_wifi = WifiMetrics {
        connected: true,
        ssid: Some("homenet".to_string()),
        encryption: WifiEncryption::Wpa3,
        ..WifiMetrics::default()
    };
    let untrusted_wifi = WifiMetrics {
        connected: true,
        ssid: Some("CafeWiFi".to_string()),
        encryption: WifiEncryption::Wpa2Aes,
        ..WifiMetrics::default()
    };

    // Trusted network -> Level 0
    assert_eq!(
        evaluate_desired_state(&cfg, &trusted_wifi, None, SecurityLevel::Level0Dormant),
        (
            SecurityLevel::Level0Dormant,
            TransitionReason::TrustedNetwork {
                ssid: "homenet".to_string()
            }
        )
    );

    // Untrusted network -> Level 1
    assert_eq!(
        evaluate_desired_state(&cfg, &untrusted_wifi, None, SecurityLevel::Level0Dormant),
        (
            SecurityLevel::Level1PublicShield,
            TransitionReason::UntrustedNetwork {
                ssid: Some("CafeWiFi".to_string())
            }
        )
    );

    // Sensitive app overrides even trusted Wi-Fi -> Level 2
    let sensitive_win = sample_window("keepassxc.exe", "Master Vault");
    let (lvl, _) = evaluate_desired_state(
        &cfg,
        &trusted_wifi,
        Some(&sensitive_win),
        SecurityLevel::Level0Dormant,
    );
    assert_eq!(lvl, SecurityLevel::Level2PhantomMode);

    // Manual override wins over everything
    cfg.security_mode = SecurityMode::ManualOverride(SecurityLevel::Level0Dormant);
    assert_eq!(
        evaluate_desired_state(
            &cfg,
            &untrusted_wifi,
            Some(&sensitive_win),
            SecurityLevel::Level2PhantomMode
        ),
        (SecurityLevel::Level0Dormant, TransitionReason::ManualLock)
    );

    // TX power step & dBm boundaries (guarded by SAFE_MIN_TX_DBM, MCS rate, & TX retry)
    assert_eq!(select_tx_power_step(-42, 0.0, -72), PowerStep::Lowest);
    assert_eq!(select_tx_power_step(-78, 0.0, -72), PowerStep::Highest);
    assert_eq!(select_tx_power_step(-45, 3.5, -72), PowerStep::Highest);
    assert_eq!(select_tx_power_dbm(-40, 0.0, -72, 1, 20), SAFE_MIN_TX_DBM);
    assert_eq!(select_tx_power_dbm(-78, 0.0, -72, 1, 20), 20);
    assert_eq!(select_tx_power_dbm(-42, 4.0, -72, 1, 20), 20);

    let health_ok = TxLinkHealth {
        rssi_dbm: -42,
        packet_loss_percent: 0.0,
        tx_retry_percent: 1.0,
        tx_bitrate_mbps: Some(540.0),
        baseline_tx_bitrate_mbps: Some(600.0),
    };
    assert!(!mcs_downshift_detected(
        health_ok.tx_bitrate_mbps,
        health_ok.baseline_tx_bitrate_mbps
    ));
    assert_eq!(select_tx_power_dbm_guarded(health_ok, -72, 1, 20), SAFE_MIN_TX_DBM);
    assert_eq!(
        select_tx_power_step_guarded(
            TxLinkHealth {
                tx_bitrate_mbps: Some(300.0),
                ..health_ok
            },
            -72
        ),
        PowerStep::Highest
    );
    assert_eq!(
        select_tx_power_dbm_guarded(
            TxLinkHealth {
                tx_retry_percent: 6.2,
                ..health_ok
            },
            -72,
            1,
            20
        ),
        20
    );

    // Encryption alert checks
    let open_wifi = WifiMetrics {
        connected: true,
        ssid: Some("AirportFree".to_string()),
        encryption: WifiEncryption::Open,
        ..WifiMetrics::default()
    };
    let wep_wifi = WifiMetrics {
        connected: true,
        ssid: Some("OldRouter".to_string()),
        encryption: WifiEncryption::Wep,
        ..WifiMetrics::default()
    };
    let tkip_wifi = WifiMetrics {
        connected: true,
        ssid: Some("LegacyNet".to_string()),
        encryption: WifiEncryption::WpaTkip,
        ..WifiMetrics::default()
    };

    assert_eq!(
        check_encryption_alert(&open_wifi).map(|(s, c, _)| (s, c)),
        Some((AlertSeverity::Critical, "WIFI_OPEN_NETWORK"))
    );
    assert_eq!(
        check_encryption_alert(&wep_wifi).map(|(s, c, _)| (s, c)),
        Some((AlertSeverity::Critical, "WIFI_WEP_DEPRECATED"))
    );
    assert_eq!(
        check_encryption_alert(&tkip_wifi).map(|(s, c, _)| (s, c)),
        Some((AlertSeverity::Warning, "WIFI_WPA_TKIP_WEAK"))
    );
    assert!(check_encryption_alert(&trusted_wifi).is_none());
    assert!(check_encryption_alert(&untrusted_wifi).is_none());
}
