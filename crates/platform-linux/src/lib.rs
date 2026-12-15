pub mod bluetooth_guard;
pub mod bus_masking;
pub mod em_shield;
pub mod glsl_overlay;
pub mod nl80211;
pub mod rf_controller;
pub mod traffic;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::LinuxBluetoothGuard;
pub use em_shield::LinuxEmShield;
pub use rf_controller::LinuxRfController;
pub use traffic_morpher::LinuxTrafficMorpher;
pub use window_watcher::LinuxWindowWatcher;

/// Construct the Linux Release 2 `PlatformBackend`.
pub fn build_linux_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "linux".to_string(),
        em_shield: Arc::new(LinuxEmShield::default()),
        rf_controller: Arc::new(LinuxRfController::default()),
        traffic_morpher: Arc::new(LinuxTrafficMorpher::default()),
        bluetooth_guard: Arc::new(LinuxBluetoothGuard::default()),
        window_watcher: Arc::new(LinuxWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::bluetooth_guard::{
        hci_write_scan_enable_cmd, parse_bluez_controller_state, validate_link_key_entropy_bytes,
    };
    use crate::bus_masking::{select_bus_masking_cpu, LinuxBusMaskingEngine};
    use crate::glsl_overlay::{
        compute_layer_margins, SoftTempestUniforms, WaylandLayerConfig, SOFT_TEMPEST_FRAG_GLSL,
        SOFT_TEMPEST_VERT_GLSL,
    };
    use crate::nl80211::{
        build_resolve_nl80211_family_msg, build_set_tx_power_mbm_msg, build_stop_sched_scan_msg,
        freq_mhz_to_wifi_band, generate_locally_administered_mac, parse_nl80211_family_id_response,
        parse_nl80211_station_metrics, parse_nla_attributes, parse_wpa_status_snapshot, push_nla,
        CTRL_ATTR_FAMILY_ID, GENL_HDRLEN, NL80211_ATTR_IFINDEX, NL80211_ATTR_STA_INFO,
        NL80211_ATTR_WIPHY_FREQ, NL80211_ATTR_WIPHY_TX_POWER_LEVEL,
        NL80211_ATTR_WIPHY_TX_POWER_SETTING, NL80211_CMD_SET_WIPHY, NL80211_CMD_STOP_SCHED_SCAN,
        NL80211_STA_INFO_SIGNAL, NL80211_STA_INFO_TX_FAILED, NL80211_STA_INFO_TX_PACKETS,
        NLMSG_HDRLEN,
    };
    use crate::traffic::nfqueue::{
        build_nfq_config_bind_msg, build_nfq_config_mode_msg, build_nfq_verdict_msg,
        compute_ipv4_checksum, compute_tcp_checksum, is_oversized_tls_app_data,
        pad_tls_client_hello_packet, parse_nfq_packet_msg, render_nftables_rules,
        DEFAULT_NFQUEUE_NUM, NFGEN_HDRLEN, NFNL_SUBSYS_QUEUE, NFQA_PACKET_HDR, NFQA_PAYLOAD,
        NFQA_VERDICT_HDR, NFQNL_MSG_VERDICT, NF_ACCEPT,
    };
    use crate::traffic::tun_dev::{build_tun_ifreq, IFF_NO_PI, IFF_TUN};
    use noisy_crap_core::{PlatformError, TrafficMorpher};
    use noisy_crap_ipc::{
        BluetoothConfig, BluetoothRadioState, DecoyScope, EmShieldConfig, OverlayTarget, PowerStep,
        ServerlessMorphConfig, TrafficMorphConfig, TrafficMorphMode, TxPowerGranularity,
        TxPowerTarget, WifiBand, WifiBandPreference, WifiEncryption, WindowRect,
    };

    #[tokio::test]
    async fn linux_all_five_subsystems_report_capabilities_and_lifecycles() {
        let backend = PlatformBackend {
            os_name: "linux".to_string(),
            em_shield: Arc::new(LinuxEmShield::default()),
            rf_controller: Arc::new(LinuxRfController::new_test_safe()),
            traffic_morpher: Arc::new(LinuxTrafficMorpher::new_test_safe(None)),
            bluetooth_guard: Arc::new(LinuxBluetoothGuard::new_test_safe()),
            window_watcher: Arc::new(LinuxWindowWatcher::new_passive()),
        };
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "linux");
        assert_eq!(caps.em.backend_name, "linux-wayland-x11-glsl");
        assert_eq!(caps.rf.backend_name, "linux-nl80211");
        assert_eq!(caps.traffic.backend_name, "linux-tun-nfqueue");
        assert_eq!(caps.bluetooth.backend_name, "linux-bluez-hci");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::ExactDbm);
        assert_eq!(caps.rf.min_dbm, Some(1));
        assert_eq!(caps.rf.max_dbm, Some(20));

        // Stage 2.3 Exact dBm RF control & Band/Probe/MAC lifecycle
        backend
            .rf_controller
            .set_band_preference(WifiBandPreference::Band5GhzOnly)
            .await
            .unwrap();
        backend
            .rf_controller
            .set_probe_suppression(true)
            .await
            .unwrap();
        backend
            .rf_controller
            .set_mac_randomization(true)
            .await
            .unwrap();
        let tx = backend
            .rf_controller
            .set_tx_power(TxPowerTarget::ExactDbm(4))
            .await
            .unwrap();
        assert_eq!(tx.exact_dbm, Some(4));
        assert_eq!(tx.step, PowerStep::Lowest);
        let metrics = backend.rf_controller.poll_metrics().await.unwrap();
        assert_eq!(metrics.band_preference, WifiBandPreference::Band5GhzOnly);
        assert!(metrics.probe_suppression_active);
        assert!(metrics.mac_randomization_active);

        // Stage 2.3 BlueZ/HCI Bluetooth Guard lifecycle
        backend
            .bluetooth_guard
            .apply_policy(BluetoothConfig::default())
            .await
            .unwrap();
        backend
            .bluetooth_guard
            .allow_temporary_pairing(25)
            .await
            .unwrap();
        assert_eq!(
            backend.bluetooth_guard.status().await.unwrap().radio_state,
            BluetoothRadioState::PairingWindowOpen
        );
        backend.bluetooth_guard.set_radio_sleep(true).await.unwrap();
        assert_eq!(
            backend.bluetooth_guard.status().await.unwrap().radio_state,
            BluetoothRadioState::OffOrAsleep
        );

        // Stage 2.2 EM Shield lifecycle
        let cfg = EmShieldConfig {
            lsb_dithering_bits: 2,
            lsb_intensity: 0.8,
            edge_softening_enabled: true,
            edge_softening_strength: 0.4,
            bus_masking_enabled: true,
            bus_masking_intensity: 0.2,
            ..EmShieldConfig::default()
        };
        backend.em_shield.apply_config(cfg).await.unwrap();
        backend
            .em_shield
            .set_target(OverlayTarget::Window {
                native_handle: 0x3a00007,
                rect: WindowRect {
                    x: 100,
                    y: 50,
                    width: 800,
                    height: 600,
                },
            })
            .await
            .unwrap();
        backend.em_shield.set_active(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let armed = backend.em_shield.status().await.unwrap();
        assert!(armed.overlay_active);
        assert!(armed.lsb_dithering_active);
        assert!(armed.edge_softening_active);
        assert!(armed.bus_masking_active);

        backend.em_shield.set_active(false).await.unwrap();
        let disarmed = backend.em_shield.status().await.unwrap();
        assert!(!disarmed.overlay_active);
        assert!(!disarmed.bus_masking_active);

        // Stage 2.4 Traffic Morpher lifecycle (Serverless Mode)
        backend
            .traffic_morpher
            .apply_config(TrafficMorphConfig::default())
            .await
            .unwrap();
        backend.traffic_morpher.start().await.unwrap();
        assert!(backend.traffic_morpher.status().await.unwrap().active);
        backend.traffic_morpher.stop().await.unwrap();
        assert!(!backend.traffic_morpher.status().await.unwrap().active);
    }

    #[test]
    fn linux_tun_ifreq_and_nfqueue_binary_codecs_match_kernel_abi() {
        let ifr = build_tun_ifreq("zc0");
        assert_eq!(&ifr[..4], b"zc0\0");
        let flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
        assert_eq!(flags, IFF_TUN | IFF_NO_PI);

        let bind_msg = build_nfq_config_bind_msg(DEFAULT_NFQUEUE_NUM, 1);
        assert_eq!(
            u16::from_be_bytes([bind_msg[NLMSG_HDRLEN + 2], bind_msg[NLMSG_HDRLEN + 3]]),
            DEFAULT_NFQUEUE_NUM
        );
        let mode_msg = build_nfq_config_mode_msg(DEFAULT_NFQUEUE_NUM, 2048, 2);
        assert!(mode_msg.len() > NLMSG_HDRLEN + NFGEN_HDRLEN);

        // Simulated NFQNL_MSG_PACKET body (`nfgenmsg` + NFQA_PACKET_HDR + NFQA_PAYLOAD)
        let mut fake_pkt_body = vec![2, 0];
        fake_pkt_body.extend_from_slice(&DEFAULT_NFQUEUE_NUM.to_be_bytes());
        let mut hdr_attr = [0u8; 7];
        hdr_attr[0..4].copy_from_slice(&42u32.to_be_bytes());
        push_nla(&mut fake_pkt_body, NFQA_PACKET_HDR, &hdr_attr);
        push_nla(&mut fake_pkt_body, NFQA_PAYLOAD, &[0x45, 0x00, 0x00, 0x28]);

        let (pkt_id, raw_ip) = parse_nfq_packet_msg(&fake_pkt_body).unwrap();
        assert_eq!(pkt_id, 42);
        assert_eq!(raw_ip, vec![0x45, 0x00, 0x00, 0x28]);

        let verdict = build_nfq_verdict_msg(
            DEFAULT_NFQUEUE_NUM,
            42,
            NF_ACCEPT,
            Some(&[0x45, 0x00, 0x00, 0x28]),
            3,
        );
        assert_eq!(
            u16::from_le_bytes([verdict[4], verdict[5]]),
            ((NFNL_SUBSYS_QUEUE as u16) << 8) | (NFQNL_MSG_VERDICT as u16)
        );
        let v_attrs = parse_nla_attributes(&verdict[NLMSG_HDRLEN + NFGEN_HDRLEN..]);
        assert!(v_attrs.iter().any(|a| a.attr_type == NFQA_VERDICT_HDR));
        assert!(v_attrs.iter().any(|a| a.attr_type == NFQA_PAYLOAD));

        let nft = render_nftables_rules(DEFAULT_NFQUEUE_NUM);
        assert!(nft.contains("table inet noisy_crap_morph"));
        assert!(nft.contains("tcp dport 443"));
        assert!(nft.contains("queue num 518 bypass"));
    }

    #[test]
    fn linux_mode_b_tls_padding_and_oversized_appdata_checks() {
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&[0x11; 32]);
        ch_body.push(0);
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1);
        ch_body.push(0);
        ch_body.extend_from_slice(&4u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x00, 0x0B, 0x00, 0x00]);

        let hs_len = ch_body.len() as u32;
        let mut hs = vec![0x01, ((hs_len >> 16) & 0xFF) as u8, ((hs_len >> 8) & 0xFF) as u8, (hs_len & 0xFF) as u8];
        hs.extend_from_slice(&ch_body);

        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);

        let mut pkt = vec![0u8; 40 + tls_rec.len()];
        pkt[0] = 0x45;
        let tot = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&tot.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let ip_cs = compute_ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_cs.to_be_bytes());
        pkt[20..22].copy_from_slice(&50001u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[40..].copy_from_slice(&tls_rec);
        let tcp_cs = compute_tcp_checksum([10, 0, 0, 2], [93, 184, 216, 34], &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_cs.to_be_bytes());

        let padded = pad_tls_client_hello_packet(&pkt, 512).expect("padded ClientHello");
        assert_eq!(padded.len(), 40 + 5 + 512);
        assert_eq!(u16::from_be_bytes([padded[43], padded[44]]), 512);
        assert_eq!(
            compute_ipv4_checksum(&padded[..20]),
            u16::from_be_bytes([padded[10], padded[11]])
        );
        assert_eq!(
            compute_tcp_checksum([10, 0, 0, 2], [93, 184, 216, 34], &padded[20..]),
            u16::from_be_bytes([padded[36], padded[37]])
        );

        let mut app_pkt = vec![0u8; 40 + 900];
        app_pkt[0] = 0x45;
        let app_tot = app_pkt.len() as u16;
        app_pkt[2..4].copy_from_slice(&app_tot.to_be_bytes());
        app_pkt[9] = 6;
        app_pkt[32] = 0x50;
        app_pkt[40..46].copy_from_slice(&[0x17, 0x03, 0x03, 0x03, 0x7F, 0xAA]);
        assert!(is_oversized_tls_app_data(&app_pkt, 512));
    }

    #[tokio::test]
    async fn linux_mode_b_local_decoy_noise_respects_bandwidth_cap_and_activity() {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();

        let morpher = LinuxTrafficMorpher::new_test_safe(Some(sink_addr));
        morpher
            .apply_config(TrafficMorphConfig {
                enabled: true,
                mode: TrafficMorphMode::ServerlessFallback,
                bandwidth_cap_kbps: 256,
                vps_peer: None,
                serverless: ServerlessMorphConfig {
                    tls_record_padding: false,
                    local_decoy_noise: true,
                    decoy_scope: DecoyScope::LanDummyBursts,
                },
            })
            .await
            .unwrap();
        morpher.start().await.unwrap();
        morpher.notify_activity_hint();

        tokio::time::sleep(Duration::from_millis(260)).await;
        let st = morpher.status().await.unwrap();
        assert!(st.active);
        assert!(st.chaff_packets_total > 0);
        morpher.stop().await.unwrap();
    }

    #[cfg(feature = "wireguard")]
    #[tokio::test]
    async fn linux_mode_a_boringtun_end_to_end_padded_and_chaff_loopback() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};
        use noisy_crap_ipc::chaff::{
            decode_chaff_frame, unwrap_chaff_from_ipv4_udp, DecodedChaffFrame,
        };
        use noisy_crap_ipc::VpsPeerConfig;
        use rand_chacha::rand_core::OsRng;

        let server_priv = StaticSecret::random_from_rng(OsRng);
        let server_pub = PublicKey::from(&server_priv);
        let client_priv = StaticSecret::random_from_rng(OsRng);
        let client_pub = PublicKey::from(&client_priv);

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
            bucket_sizes: vec![512, 1360],
            has_private_key: true,
        };
        let tunnel = crate::traffic::vps_tunnel::LinuxVpsChaffTunnel::start_with_private_key(
            &peer_cfg,
            client_priv.to_bytes(),
            512,
            false,
        )
        .await
        .expect("start LinuxVpsChaffTunnel");

        tokio::time::sleep(Duration::from_millis(250)).await;
        let payload_small = b"linux-zero-silhouette-secret".to_vec();
        let payload_large = vec![0xEFu8; 700];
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

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(chaff_count.load(std::sync::atomic::Ordering::Relaxed) > 0);
        for sz in wire_sizes.lock().unwrap().iter() {
            assert!(*sz == 572 || *sz == 1420, "unexpected WireGuard UDP packet size: {sz}");
        }

        tunnel.stop();
        server_task.abort();
    }

    #[test]
    fn nl80211_binary_codec_wpa_and_mac_generators() {
        use crate::nl80211::{
            build_set_rts_threshold_msg, NL80211_ATTR_WIPHY_RTS_THRESHOLD,
            NL80211_RATE_INFO_BITRATE32, NL80211_RTS_THRESHOLD_DISABLE,
            NL80211_STA_INFO_TX_BITRATE, NL80211_STA_INFO_TX_RETRIES,
        };
        let resolve = build_resolve_nl80211_family_msg(10);
        assert!(resolve.len() > NLMSG_HDRLEN + GENL_HDRLEN);

        let mut fake_reply = vec![1u8, 1, 0, 0];
        push_nla(&mut fake_reply, CTRL_ATTR_FAMILY_ID, &29u16.to_le_bytes());
        assert_eq!(parse_nl80211_family_id_response(&fake_reply), Some(29));

        let tx_msg = build_set_tx_power_mbm_msg(29, 3, 5, 11);
        assert_eq!(tx_msg[NLMSG_HDRLEN], NL80211_CMD_SET_WIPHY);
        let attrs = parse_nla_attributes(&tx_msg[NLMSG_HDRLEN + GENL_HDRLEN..]);
        assert!(attrs
            .iter()
            .any(|a| a.attr_type == NL80211_ATTR_IFINDEX && a.payload == 3u32.to_le_bytes()));
        assert!(attrs
            .iter()
            .any(|a| a.attr_type == NL80211_ATTR_WIPHY_TX_POWER_SETTING));
        assert!(attrs
            .iter()
            .any(|a| a.attr_type == NL80211_ATTR_WIPHY_TX_POWER_LEVEL
                && a.payload == 500u32.to_le_bytes()));

        let stop_scan = build_stop_sched_scan_msg(29, 3, 12);
        assert_eq!(stop_scan[NLMSG_HDRLEN], NL80211_CMD_STOP_SCHED_SCAN);

        let rts_on = build_set_rts_threshold_msg(29, 3, Some(256), 13);
        let rts_on_attrs = parse_nla_attributes(&rts_on[NLMSG_HDRLEN + GENL_HDRLEN..]);
        assert!(rts_on_attrs.iter().any(|a| {
            a.attr_type == NL80211_ATTR_WIPHY_RTS_THRESHOLD && a.payload == 256u32.to_le_bytes()
        }));
        let rts_off = build_set_rts_threshold_msg(29, 3, None, 14);
        let rts_off_attrs = parse_nla_attributes(&rts_off[NLMSG_HDRLEN + GENL_HDRLEN..]);
        assert!(rts_off_attrs.iter().any(|a| {
            a.attr_type == NL80211_ATTR_WIPHY_RTS_THRESHOLD
                && a.payload == NL80211_RTS_THRESHOLD_DISABLE.to_le_bytes()
        }));

        let mut rate_nested = Vec::new();
        push_nla(&mut rate_nested, NL80211_RATE_INFO_BITRATE32, &8667u32.to_le_bytes());

        let mut sta_nested = Vec::new();
        push_nla(&mut sta_nested, NL80211_STA_INFO_SIGNAL, &[(-49i8) as u8]);
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_BITRATE, &rate_nested);
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_PACKETS, &1200u32.to_le_bytes());
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_RETRIES, &24u32.to_le_bytes());
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_FAILED, &3u32.to_le_bytes());
        let mut sta_attrs = Vec::new();
        push_nla(&mut sta_attrs, NL80211_ATTR_WIPHY_FREQ, &5180u32.to_le_bytes());
        push_nla(&mut sta_attrs, NL80211_ATTR_STA_INFO, &sta_nested);
        let stats = parse_nl80211_station_metrics(&sta_attrs);
        assert_eq!(stats.signal_dbm, Some(-49));
        assert_eq!(stats.tx_packets, Some(1200));
        assert_eq!(stats.tx_retries, Some(24));
        assert_eq!(stats.tx_failed, Some(3));
        assert_eq!(stats.tx_bitrate_mbps, Some(866.7));
        assert_eq!(freq_mhz_to_wifi_band(5180), WifiBand::Band5Ghz);
        assert_eq!(freq_mhz_to_wifi_band(2437), WifiBand::Band2_4Ghz);

        let wpa = parse_wpa_status_snapshot(
            "wpa_state=COMPLETED\nssid=CorpZero\nbssid=aa:bb:cc:dd:ee:ff\nfreq=5200\nkey_mgmt=SAE\n",
        );
        assert!(wpa.connected);
        assert_eq!(wpa.ssid.as_deref(), Some("CorpZero"));
        assert_eq!(wpa.encryption, WifiEncryption::Wpa3);

        let mac = generate_locally_administered_mac();
        let first_octet = u8::from_str_radix(&mac[..2], 16).unwrap();
        assert_eq!(first_octet & 0x03, 0x02);
    }

    #[test]
    fn bluetooth_hci_knob_and_bluez_parser() {
        assert_eq!(hci_write_scan_enable_cmd(0x00), [0x01, 0x1A, 0x0C, 0x01, 0x00]);
        assert_eq!(hci_write_scan_enable_cmd(0x03), [0x01, 0x1A, 0x0C, 0x01, 0x03]);

        assert!(validate_link_key_entropy_bytes(16, true).is_ok());
        assert!(matches!(
            validate_link_key_entropy_bytes(7, true),
            Err(PlatformError::DriverRejected(_))
        ));
        assert!(validate_link_key_entropy_bytes(7, false).is_ok());

        let show = "Controller 11:22:33:44:55:66 laptop-bt\n\tPowered: yes\n\tDiscoverable: no\n\tPairable: no\n";
        let connected = "Device AA:BB:CC:11:22:33 WH-1000XM5\n";
        let snap = parse_bluez_controller_state(show, connected);
        assert!(snap.radio_present);
        assert!(snap.powered);
        assert!(!snap.discoverable);
        assert!(!snap.pairable);
        assert_eq!(snap.active_connections, 1);
    }

    #[test]
    fn glsl_shaders_uniforms_and_layer_margins_match_tempest_spec() {
        assert!(SOFT_TEMPEST_VERT_GLSL.contains("#version 300 es"));
        assert!(SOFT_TEMPEST_VERT_GLSL.contains("gl_VertexID"));
        assert!(SOFT_TEMPEST_FRAG_GLSL.contains("pcg_hash"));
        assert!(SOFT_TEMPEST_FRAG_GLSL.contains("0.035"));

        let cfg = EmShieldConfig {
            lsb_dithering_enabled: true,
            lsb_dithering_bits: 2,
            lsb_intensity: 0.5,
            edge_softening_enabled: true,
            edge_softening_strength: 0.75,
            ..EmShieldConfig::default()
        };
        let uniforms = SoftTempestUniforms::from_config(&cfg, 7, [1, 2, 3, 4]);
        assert!((uniforms.lsb_amplitude - (1.0 / 255.0)).abs() < 1e-6);
        assert!((uniforms.edge_soften - 0.75).abs() < 1e-6);
        assert_eq!(uniforms.frame_index, 7);

        let wl_cfg = WaylandLayerConfig::default();
        assert_eq!(wl_cfg.layer, 3);
        assert_eq!(wl_cfg.exclusive_zone, -1);
        assert_eq!(wl_cfg.keyboard_interactivity, 0);
        assert!(wl_cfg.click_through_input_region);

        assert_eq!(
            compute_layer_margins(OverlayTarget::FullDisplay, 1920, 1080),
            (0, 0, 0, 0)
        );
        assert_eq!(
            compute_layer_margins(
                OverlayTarget::Window {
                    native_handle: 1,
                    rect: WindowRect {
                        x: 100,
                        y: 50,
                        width: 800,
                        height: 600,
                    },
                },
                1920,
                1080
            ),
            (50, 1020, 430, 100)
        );
    }

    #[test]
    fn linux_bus_masking_cpu_selection_and_burst_lifecycle() {
        assert_eq!(select_bus_masking_cpu(1), 0);
        assert_eq!(select_bus_masking_cpu(2), 1);
        assert_eq!(select_bus_masking_cpu(16), 15);

        let engine = LinuxBusMaskingEngine::new_with_buffer_bytes(256 * 1024);
        assert!(!engine.is_armed());
        assert_eq!(engine.burst_count(), 0);

        engine.set_policy(true, 0.2);
        std::thread::sleep(Duration::from_millis(120));
        assert!(engine.is_armed());
        assert!(engine.burst_count() >= 1);
        assert!(engine.cpu_percent() < 10.0);

        engine.set_policy(false, 0.2);
        assert!(!engine.is_armed());
        assert_eq!(engine.cpu_percent(), 0.0);
    }
}
