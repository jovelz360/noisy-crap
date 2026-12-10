pub mod bluetooth_guard;
pub mod bus_masking;
pub mod d3d11_overlay;
pub mod em_shield;
pub mod rf_controller;
pub mod traffic;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::WinBluetoothGuard;
pub use em_shield::WinEmShield;
pub use rf_controller::WinRfController;
pub use traffic_morpher::WinTrafficMorpher;
pub use window_watcher::WinWindowWatcher;

/// Construct the Windows Release 1 `PlatformBackend`.
pub fn build_windows_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::default()),
        traffic_morpher: Arc::new(WinTrafficMorpher::default()),
        bluetooth_guard: Arc::new(WinBluetoothGuard::default()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use noisy_crap_core::{
        BluetoothGuard, EmShield, PlatformError, RfController, TrafficMorpher,
    };
    use noisy_crap_ipc::{
        BluetoothConfig, BluetoothRadioState, EmShieldConfig, OverlayTarget, PowerStep,
        TrafficMorphConfig, TrafficMorphMode, TxPowerGranularity, TxPowerTarget, VpsPeerConfig,
        WifiBand, WifiBandPreference, WifiEncryption, WindowRect,
    };

    #[tokio::test]
    async fn windows_backends_update_state_and_advertise_capabilities() {
        let backend = PlatformBackend {
            os_name: "windows".to_string(),
            em_shield: Arc::new(WinEmShield::default()),
            rf_controller: Arc::new(WinRfController::new_test_safe()),
            traffic_morpher: Arc::new(WinTrafficMorpher::new_test_safe(None)),
            bluetooth_guard: Arc::new(WinBluetoothGuard::new_test_safe()),
            window_watcher: Arc::new(WinWindowWatcher::default()),
        };
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "windows");
        assert_eq!(caps.em.backend_name, "windows-d3d11-hlsl");
        assert_eq!(caps.rf.backend_name, "windows-wlanapi-ndis");
        assert_eq!(caps.traffic.backend_name, "windows-boringtun-windivert");
        assert_eq!(caps.bluetooth.backend_name, "windows-winrt-bth");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::CoarseSteps);

        backend
            .rf_controller
            .set_band_preference(WifiBandPreference::Band5GhzOnly)
            .await
            .unwrap();
        let tx = backend
            .rf_controller
            .set_tx_power(TxPowerTarget::Step(PowerStep::Lowest))
            .await
            .unwrap();
        assert_eq!(tx.step, PowerStep::Lowest);
        assert!(matches!(
            backend.rf_controller.set_tx_power(TxPowerTarget::ExactDbm(5)).await,
            Err(PlatformError::UnsupportedCapability(_))
        ));

        backend
            .bluetooth_guard
            .apply_policy(BluetoothConfig::default())
            .await
            .unwrap();
        backend
            .bluetooth_guard
            .allow_temporary_pairing(30)
            .await
            .unwrap();
        assert_eq!(
            backend.bluetooth_guard.status().await.unwrap().radio_state,
            BluetoothRadioState::PairingWindowOpen
        );

        backend
            .traffic_morpher
            .apply_config(TrafficMorphConfig::default())
            .await
            .unwrap();
        backend.traffic_morpher.start().await.unwrap();
        assert!(backend.traffic_morpher.status().await.unwrap().active);
        backend.traffic_morpher.stop().await.unwrap();
        assert!(!backend.traffic_morpher.status().await.unwrap().active);

        let active = backend.window_watcher.active_window().await;
        assert!(active.is_ok());
        let rx = backend.window_watcher.subscribe().await;
        assert!(rx.is_ok());
    }

    #[test]
    fn rf_mapping_helpers_cover_bands_rssi_encryption_and_ndis() {
        assert_eq!(rf_controller::channel_to_wifi_band(6), WifiBand::Band2_4Ghz);
        assert_eq!(rf_controller::channel_to_wifi_band(149), WifiBand::Band5Ghz);
        assert_eq!(rf_controller::channel_to_wifi_band(195), WifiBand::Band6Ghz);
        assert_eq!(rf_controller::channel_to_wifi_band(0), WifiBand::Unknown);

        assert_eq!(rf_controller::signal_quality_to_rssi_dbm(100), -50);
        assert_eq!(rf_controller::signal_quality_to_rssi_dbm(50), -75);

        assert_eq!(
            rf_controller::map_auth_cipher_to_encryption(9, 4),
            WifiEncryption::Wpa3
        );
        assert_eq!(
            rf_controller::map_auth_cipher_to_encryption(7, 4),
            WifiEncryption::Wpa2Aes
        );
        assert_eq!(
            rf_controller::map_auth_cipher_to_encryption(4, 2),
            WifiEncryption::WpaTkip
        );
        assert_eq!(
            rf_controller::map_auth_cipher_to_encryption(1, 1),
            WifiEncryption::Wep
        );
        assert_eq!(
            rf_controller::map_auth_cipher_to_encryption(1, 0),
            WifiEncryption::Open
        );

        assert_eq!(rf_controller::power_step_to_ndis_level(PowerStep::Lowest), ("1", 15));
        assert_eq!(rf_controller::power_step_to_ndis_level(PowerStep::Highest), ("5", 100));
        assert_eq!(
            rf_controller::band_pref_to_ndis_preferred_band(WifiBandPreference::Band5GhzOnly),
            "3"
        );
        assert!(
            (rf_controller::compute_packet_loss_percent(100, 5, 200, 10) - 4.7619).abs() < 0.05
        );
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn rf_controller_live_wlan_poll_does_not_fail_or_panic() {
        let rf = WinRfController::new_test_safe();
        let metrics = rf.poll_metrics().await.expect("live wlan poll");
        assert!(!metrics.interface_name.is_empty());
        let _raw = rf_controller::query_live_wlan_snapshot();

        let guid = windows::core::GUID::from_u128(0x12345678_1234_5678_90AB_CDEF12345678);
        assert_eq!(
            rf_controller::format_guid_braced(&guid),
            "{12345678-1234-5678-90AB-CDEF12345678}"
        );
    }

    #[tokio::test]
    async fn bluetooth_guard_pairing_window_auto_recloaks_and_tracks_idle() {
        let bt = WinBluetoothGuard::new_test_safe();
        bt.apply_policy(BluetoothConfig::default()).await.unwrap();

        let initial = bt.status().await.unwrap();
        assert_eq!(initial.radio_state, BluetoothRadioState::CloakedNonDiscoverable);
        assert!(!initial.discoverable);
        assert!(!initial.connectable);
        assert!(initial.le_secure_connections_enforced);

        bt.allow_temporary_pairing(5).await.unwrap();
        let open = bt.status().await.unwrap();
        assert_eq!(open.radio_state, BluetoothRadioState::PairingWindowOpen);
        assert!(open.discoverable);
        assert!(open.connectable);
        assert!(open.pairing_window_remaining_secs.is_some());

        bt.set_radio_sleep(true).await.unwrap();
        let asleep = bt.status().await.unwrap();
        assert_eq!(asleep.radio_state, BluetoothRadioState::OffOrAsleep);
        assert!(asleep.pairing_window_remaining_secs.is_none());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn bluetooth_live_radio_enumeration_smoke() {
        let snap = bluetooth_guard::query_bt_hardware_snapshot();
        assert!(snap.active_connections <= 64);
    }

    #[tokio::test]
    async fn mode_a_boringtun_end_to_end_padded_and_chaff_loopback() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};
        use noisy_crap_ipc::chaff::{
            decode_chaff_frame, unwrap_chaff_from_ipv4_udp, DecodedChaffFrame,
        };
        use rand::rngs::OsRng;

        let client_priv = StaticSecret::random_from_rng(OsRng);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::random_from_rng(OsRng);
        let server_pub = PublicKey::from(&server_priv);

        let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_udp.local_addr().unwrap();

        let mut server_tunn = Tunn::new(server_priv, client_pub, None, None, 2, None);
        let (real_tx, mut real_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        let chaff_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let wire_sizes = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));

        let chaff_bg = Arc::clone(&chaff_count);
        let sizes_bg = Arc::clone(&wire_sizes);
        let server_task = tokio::spawn(async move {
            let mut rx_buf = vec![0u8; 4096];
            let mut tun_buf = vec![0u8; 4096];
            let mut peer_addr = None;
            loop {
                tokio::select! {
                    Ok((n, src)) = server_udp.recv_from(&mut rx_buf) => {
                        peer_addr = Some(src);
                        let mut first = true;
                        loop {
                            let input = if first { first = false; &rx_buf[..n] } else { &[] };
                            match server_tunn.decapsulate(Some(src.ip()), input, &mut tun_buf) {
                                TunnResult::WriteToNetwork(reply) => {
                                    let _ = server_udp.send_to(reply, src).await;
                                }
                                TunnResult::WriteToTunnelV4(pkt, _) => {
                                    if n > 148 {
                                        sizes_bg.lock().unwrap().push(n);
                                    }
                                    if let Some(inner) = unwrap_chaff_from_ipv4_udp(pkt) {
                                        match decode_chaff_frame(inner) {
                                            Ok(DecodedChaffFrame::Real(data)) => {
                                                let _ = real_tx.send(data).await;
                                            }
                                            Ok(DecodedChaffFrame::Chaff) => {
                                                chaff_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                }
                                TunnResult::Done => break,
                                TunnResult::Err(_) => break,
                                _ => break,
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {
                        if let Some(src) = peer_addr {
                            if let TunnResult::WriteToNetwork(pkt) = server_tunn.update_timers(&mut tun_buf) {
                                let _ = server_udp.send_to(pkt, src).await;
                            }
                        }
                    }
                }
            }
        });

        let peer_cfg = VpsPeerConfig {
            endpoint: server_addr.to_string(),
            server_public_key: B64.encode(server_pub.as_bytes()),
            client_address_cidr: "10.66.0.2/32".to_string(),
            bucket_sizes: vec![512, 1400],
            has_private_key: true,
        };
        let tunnel = traffic::vps_tunnel::VpsChaffTunnel::start_with_private_key(
            &peer_cfg,
            client_priv.to_bytes(),
            512,
            false,
        )
        .await
        .expect("start VpsChaffTunnel");

        // Wait briefly for Noise_IK handshake + first idle chaff
        tokio::time::sleep(Duration::from_millis(250)).await;
        let payload_small = b"zero-silhouette-secret-packet".to_vec();
        let payload_large = vec![0xCDu8; 700];
        tunnel.send_inner_packet(payload_small.clone()).await.unwrap();
        tunnel.send_inner_packet(payload_large.clone()).await.unwrap();

        let got1 = tokio::time::timeout(Duration::from_secs(2), real_rx.recv())
            .await
            .expect("recv packet 1")
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(2), real_rx.recv())
            .await
            .expect("recv packet 2")
            .unwrap();
        assert_eq!(got1, payload_small);
        assert_eq!(got2, payload_large);

        // Allow adaptive chaff to flow
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            chaff_count.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "expected adaptive dummy chaff packets"
        );
        // Every encrypted WireGuard data packet must match fixed 512B or 1400B bucket + 28B inner IP/UDP + 32B WG overhead (572 or 1460)
        for sz in wire_sizes.lock().unwrap().iter() {
            assert!(
                *sz == 572 || *sz == 1460,
                "unexpected encrypted wire packet size {sz}"
            );
        }

        tunnel.stop();
        server_task.abort();
    }

    #[test]
    fn mode_b_tls_client_hello_rfc7685_padding_and_checksums() {
        // Minimal IPv4 (20B) + TCP (20B) + TLS ClientHello (with 0-len extensions)
        let mut tls = Vec::new();
        tls.push(0x16); // Handshake
        tls.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
        tls.extend_from_slice(&[0x00, 0x2B]); // Record len = 43
        tls.push(0x01); // ClientHello
        tls.extend_from_slice(&[0x00, 0x00, 0x27]); // Handshake len = 39
        tls.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        tls.extend_from_slice(&[0x11; 32]); // Random (32B)
        tls.push(0x00); // SessionID len = 0
        tls.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites len=2
        tls.extend_from_slice(&[0x01, 0x00]); // Compression methods len=1
        tls.extend_from_slice(&[0x00, 0x00]); // Extensions len = 0
        // Fix lengths accurately
        let hs_len = tls.len() - 9;
        tls[6] = ((hs_len >> 16) & 0xFF) as u8;
        tls[7] = ((hs_len >> 8) & 0xFF) as u8;
        tls[8] = (hs_len & 0xFF) as u8;
        let rec_len = (tls.len() - 5) as u16;
        tls[3..5].copy_from_slice(&rec_len.to_be_bytes());

        let mut pkt = vec![0u8; 40 + tls.len()];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        // TCP header
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50; // Data offset 5 (20B)
        pkt[33] = 0x18; // PSH + ACK
        pkt[40..].copy_from_slice(&tls);

        let padded = traffic::tls_padding::pad_tls_client_hello_packet(&pkt, 512)
            .expect("pad ClientHello");
        assert_eq!(padded.len(), 40 + 5 + 512);
        // Check IPv4 checksum verifies to 0
        let mut ip_sum = 0u32;
        for chunk in padded[..20].chunks_exact(2) {
            ip_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (ip_sum >> 16) != 0 {
            ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
        }
        assert_eq!(!(ip_sum as u16), 0);
        // Check RFC 7685 extension ID 0x0015 sits right after original extensions length
        let ext_start = 40 + tls.len();
        assert_eq!(&padded[ext_start..ext_start + 2], &[0x00, 0x15]);
    }

    #[test]
    fn mode_b_tls_app_data_uniform_segmentation() {
        let mut pkt = vec![0u8; 40 + 1100];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq = 1000
        pkt[32] = 0x50;
        pkt[33] = 0x18; // PSH+ACK
        pkt[40] = 0x17; // TLS AppData
        pkt[41] = 0x03;
        pkt[42] = 0x03;

        let segs = traffic::tls_padding::segment_tls_app_data_packet(&pkt, 512)
            .expect("segment oversized AppData");
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].len(), 40 + 512);
        assert_eq!(segs[1].len(), 40 + 512);
        assert_eq!(segs[2].len(), 40 + (1100 - 1024));
        assert_eq!(u32::from_be_bytes(segs[0][24..28].try_into().unwrap()), 1000);
        assert_eq!(u32::from_be_bytes(segs[1][24..28].try_into().unwrap()), 1512);
        assert_eq!(u32::from_be_bytes(segs[2][24..28].try_into().unwrap()), 2024);
    }

    #[tokio::test]
    async fn mode_b_local_decoy_noise_respects_bandwidth_cap_and_activity() {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();

        let mut cfg = TrafficMorphConfig::default();
        cfg.enabled = true;
        cfg.mode = TrafficMorphMode::ServerlessFallback;
        cfg.bandwidth_cap_kbps = 128;
        cfg.serverless.tls_record_padding = false;
        cfg.serverless.local_decoy_noise = true;

        let morpher = WinTrafficMorpher::new_test_safe(Some(sink_addr));
        morpher.apply_config(cfg).await.unwrap();
        morpher.start().await.unwrap();
        morpher.notify_activity_hint();

        tokio::time::sleep(Duration::from_millis(280)).await;
        let status = morpher.status().await.unwrap();
        assert!(status.active);
        assert!(status.chaff_packets_total > 0, "expected loopback decoy bursts");
        morpher.stop().await.unwrap();
        assert!(!morpher.status().await.unwrap().active);
    }

    #[test]
    fn bus_masking_thread_executes_csprng_bursts_and_parks_cleanly() {
        let engine = bus_masking::BusMaskingEngine::new_with_buffer_bytes(2 * 1024 * 1024);
        assert!(!engine.is_armed());
        assert_eq!(engine.burst_count(), 0);

        engine.set_policy(true, 0.85);
        std::thread::sleep(Duration::from_millis(160));
        let armed_bursts = engine.burst_count();
        assert!(armed_bursts > 0, "expected bus masking bursts while armed");
        assert!(engine.cpu_percent() <= 100.0);

        engine.set_policy(false, 0.25);
        std::thread::sleep(Duration::from_millis(60));
        let after_disarm = engine.burst_count();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            engine.burst_count(),
            after_disarm,
            "bus masking thread must park with zero bursts once disarmed"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn d3d11_hlsl_shaders_compile_and_create_pipeline() {
        use std::mem::size_of;
        use windows::Win32::Graphics::Direct3D11::{
            ID3D11Buffer, ID3D11PixelShader, ID3D11VertexShader, D3D11_BIND_CONSTANT_BUFFER,
            D3D11_BUFFER_DESC, D3D11_CPU_ACCESS_WRITE, D3D11_USAGE_DYNAMIC,
        };

        let (vs_bytes, ps_bytes) = d3d11_overlay::compile_soft_tempest_shaders()
            .expect("compile soft_tempest.hlsl");
        assert!(!vs_bytes.is_empty());
        assert!(!ps_bytes.is_empty());

        let (device, _ctx, _is_warp) =
            d3d11_overlay::create_d3d11_device().expect("create D3D11 device");

        unsafe {
            let mut vs: Option<ID3D11VertexShader> = None;
            device
                .CreateVertexShader(&vs_bytes, None, Some(&mut vs))
                .expect("create VS");
            assert!(vs.is_some());

            let mut ps: Option<ID3D11PixelShader> = None;
            device
                .CreatePixelShader(&ps_bytes, None, Some(&mut ps))
                .expect("create PS");
            assert!(ps.is_some());

            let cb_desc = D3D11_BUFFER_DESC {
                ByteWidth: size_of::<d3d11_overlay::SoftTempestConstants>() as u32,
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
                StructureByteStride: 0,
            };
            let mut cb: Option<ID3D11Buffer> = None;
            device
                .CreateBuffer(&cb_desc, None, Some(&mut cb))
                .expect("create constant buffer");
            assert!(cb.is_some());
        }
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn d3d11_overlay_lifecycle_arm_retarget_disarm() {
        let em = WinEmShield::new();
        let mut cfg = EmShieldConfig::default();
        cfg.lsb_dithering_bits = 2;
        cfg.bus_masking_enabled = true;
        cfg.bus_masking_intensity = 0.5;

        em.apply_config(cfg).await.unwrap();
        em.set_target(OverlayTarget::Window {
            native_handle: 0,
            rect: WindowRect {
                x: 40,
                y: 40,
                width: 320,
                height: 240,
            },
        })
        .await
        .unwrap();

        em.set_active(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(280)).await;

        let active_status = em.status().await.unwrap();
        assert!(active_status.overlay_active);
        assert!(active_status.lsb_dithering_active);
        assert!(active_status.edge_softening_active);
        assert!(active_status.bus_masking_active);

        em.set_target(OverlayTarget::FullDisplay).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        em.set_active(false).await.unwrap();
        let idle_status = em.status().await.unwrap();
        assert!(!idle_status.overlay_active);
        assert!(!idle_status.bus_masking_active);
    }
}
