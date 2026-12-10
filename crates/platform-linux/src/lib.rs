pub mod bluetooth_guard;
pub mod bus_masking;
pub mod em_shield;
pub mod glsl_overlay;
pub mod nl80211;
pub mod rf_controller;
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
        traffic_morpher: Arc::new(LinuxTrafficMorpher),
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
    use noisy_crap_core::PlatformError;
    use noisy_crap_ipc::{
        BluetoothConfig, BluetoothRadioState, EmShieldConfig, OverlayTarget, PowerStep,
        TxPowerGranularity, TxPowerTarget, WifiBand, WifiBandPreference, WifiEncryption, WindowRect,
    };

    #[tokio::test]
    async fn linux_em_rf_bt_lifecycles_and_remaining_traffic_stub() {
        let backend = PlatformBackend {
            os_name: "linux".to_string(),
            em_shield: Arc::new(LinuxEmShield::default()),
            rf_controller: Arc::new(LinuxRfController::new_test_safe()),
            traffic_morpher: Arc::new(LinuxTrafficMorpher),
            bluetooth_guard: Arc::new(LinuxBluetoothGuard::new_test_safe()),
            window_watcher: Arc::new(LinuxWindowWatcher::new_passive()),
        };
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "linux");
        assert_eq!(caps.em.backend_name, "linux-wayland-x11-glsl");
        assert_eq!(caps.rf.backend_name, "linux-nl80211");
        assert_eq!(caps.bluetooth.backend_name, "linux-bluez-hci");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::ExactDbm);
        assert_eq!(caps.rf.min_dbm, Some(1));
        assert_eq!(caps.rf.max_dbm, Some(20));

        // Remaining Traffic Morpher stub returns UnsupportedCapability until Stage 2.4
        assert!(matches!(
            backend.traffic_morpher.start().await,
            Err(PlatformError::UnsupportedCapability(_))
        ));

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
    }

    #[test]
    fn nl80211_binary_codec_wpa_and_mac_generators() {
        let resolve = build_resolve_nl80211_family_msg(10);
        assert!(resolve.len() > NLMSG_HDRLEN + GENL_HDRLEN);

        // Simulated CTRL_CMD_NEWFAMILY reply body (`genlmsghdr` + CTRL_ATTR_FAMILY_ID=29)
        let mut fake_reply = vec![1u8, 1, 0, 0];
        push_nla(&mut fake_reply, CTRL_ATTR_FAMILY_ID, &29u16.to_le_bytes());
        assert_eq!(parse_nl80211_family_id_response(&fake_reply), Some(29));

        // TX power message (`5 dBm` -> `500 mBm`)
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

        // Nested NL80211_ATTR_STA_INFO parsing (-49 dBm signal, 1200 tx, 3 failed, 5180 MHz)
        let mut sta_nested = Vec::new();
        push_nla(&mut sta_nested, NL80211_STA_INFO_SIGNAL, &[(-49i8) as u8]);
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_PACKETS, &1200u32.to_le_bytes());
        push_nla(&mut sta_nested, NL80211_STA_INFO_TX_FAILED, &3u32.to_le_bytes());
        let mut sta_attrs = Vec::new();
        push_nla(&mut sta_attrs, NL80211_ATTR_WIPHY_FREQ, &5180u32.to_le_bytes());
        push_nla(&mut sta_attrs, NL80211_ATTR_STA_INFO, &sta_nested);
        let stats = parse_nl80211_station_metrics(&sta_attrs);
        assert_eq!(stats.signal_dbm, Some(-49));
        assert_eq!(stats.tx_packets, Some(1200));
        assert_eq!(stats.tx_failed, Some(3));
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
