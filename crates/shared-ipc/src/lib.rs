pub mod chaff;
pub mod config;
pub mod protocol;
pub mod state;
pub mod telemetry;

pub use chaff::*;
pub use config::*;
pub use protocol::*;
pub use state::*;
pub use telemetry::*;

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    #[test]
    fn app_config_default_roundtrip() {
        let cfg = AppConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize default config");
        let parsed: AppConfig = serde_json::from_str(&json).expect("deserialize default config");
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn ipc_envelope_roundtrip_requests_responses_events() {
        let samples = vec![
            IpcEnvelope::new(1, IpcMessage::Request(IpcRequest::Ping)),
            IpcEnvelope::new(
                2,
                IpcMessage::Request(IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
                    SecurityLevel::Level2PhantomMode,
                ))),
            ),
            IpcEnvelope::new(
                3,
                IpcMessage::Response(IpcResponse::Pong {
                    daemon_version: "0.1.0".to_string(),
                    protocol_version: PROTOCOL_VERSION,
                    os: "windows".to_string(),
                }),
            ),
            IpcEnvelope::new(
                4,
                IpcMessage::Event(IpcEvent::SecurityStateChanged {
                    previous: SecurityLevel::Level0Dormant,
                    current: SecurityLevel::Level1PublicShield,
                    reason: TransitionReason::UntrustedNetwork {
                        ssid: Some("CafeWiFi".to_string()),
                    },
                }),
            ),
        ];

        for env in samples {
            let encoded = encode_frame(&env).expect("encode frame");
            let (decoded, consumed) = decode_frame(&encoded).expect("decode frame");
            assert_eq!(consumed, encoded.len());
            assert_eq!(env, decoded);
        }
    }

    #[test]
    fn ipc_framing_rejects_partial_oversized_and_bad_version() {
        let env = IpcEnvelope::new(7, IpcMessage::Request(IpcRequest::GetSnapshot));
        let mut frame = encode_frame(&env).expect("encode");

        // Partial header & partial body
        assert!(matches!(decode_frame(&frame[..2]), Err(CodecError::IncompleteFrame)));
        assert!(matches!(
            decode_frame(&frame[..frame.len() - 1]),
            Err(CodecError::IncompleteFrame)
        ));

        // Oversized length prefix
        let too_big = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_le_bytes();
        assert!(matches!(decode_frame(&too_big), Err(CodecError::FrameTooLarge(_))));

        // Version mismatch
        let mut bad_env = env.clone();
        bad_env.version = PROTOCOL_VERSION + 1;
        frame = encode_frame(&bad_env).expect("encode bad version");
        assert!(matches!(
            decode_frame(&frame),
            Err(CodecError::UnsupportedVersion(_))
        ));
    }

    #[test]
    fn telemetry_snapshot_roundtrip() {
        let snapshot = TelemetrySnapshot {
            timestamp_unix_ms: 1_765_000_000_000,
            active_level: SecurityLevel::Level2PhantomMode,
            security_mode: SecurityMode::AutoContext,
            last_transition_reason: TransitionReason::SensitiveAppFocused {
                process_name: "keepassxc.exe".to_string(),
                window_title: "Vault - KeePassXC".to_string(),
            },
            wifi: WifiMetrics::default(),
            em_shield: EmShieldStatus::default(),
            traffic_morph: TrafficMorphStatus::default(),
            bluetooth: BluetoothStatus::default(),
            focused_window: Some(ActiveWindowInfo {
                pid: 4242,
                process_name: "keepassxc.exe".to_string(),
                executable_path: Some("C:\\Program Files\\KeePassXC\\keepassxc.exe".to_string()),
                window_title: "Vault - KeePassXC".to_string(),
                native_handle: 0x0012_3456,
                rect: WindowRect {
                    x: 100,
                    y: 80,
                    width: 960,
                    height: 640,
                },
            }),
            daemon_cpu_percent: 1.4,
            daemon_ram_mb: 18.2,
        };

        let json = serde_json::to_string(&snapshot).expect("serialize telemetry");
        let parsed: TelemetrySnapshot = serde_json::from_str(&json).expect("deserialize telemetry");
        assert_eq!(snapshot, parsed);
    }

    #[test]
    fn chaff_encode_decode_buckets_and_errors() {
        let mut rng = ChaCha20Rng::from_seed([0x42; 32]);

        let small_payload = b"hello-zero-silhouette";
        let f1 = encode_real_frame(small_payload, &DEFAULT_BUCKETS, &mut rng).expect("512B bucket");
        let f2 = encode_real_frame(small_payload, &DEFAULT_BUCKETS, &mut rng).expect("512B bucket 2");
        assert_eq!(f1.len(), 512);
        assert_eq!(f2.len(), 512);
        assert_ne!(f1, f2, "CSPRNG padding must differ across frames");
        assert_eq!(
            decode_chaff_frame(&f1).expect("decode small"),
            DecodedChaffFrame::Real(small_payload.to_vec())
        );

        let medium_payload = vec![0xAB; 700];
        let f_med =
            encode_real_frame(&medium_payload, &DEFAULT_BUCKETS, &mut rng).expect("1360B bucket");
        assert_eq!(f_med.len(), 1360);
        assert_eq!(
            decode_chaff_frame(&f_med).expect("decode medium"),
            DecodedChaffFrame::Real(medium_payload)
        );

        let chaff = encode_chaff_frame(1360, &mut rng).expect("chaff frame");
        assert_eq!(chaff.len(), 1360);
        assert_eq!(decode_chaff_frame(&chaff).expect("decode chaff"), DecodedChaffFrame::Chaff);

        // Oversized payload & oversized bucket rejected cleanly
        let oversized = vec![0x11; 1360];
        assert!(matches!(
            encode_real_frame(&oversized, &DEFAULT_BUCKETS, &mut rng),
            Err(ChaffError::PayloadTooLarge { .. })
        ));
        assert_eq!(
            encode_chaff_frame(MAX_BUCKET_BYTES + 1, &mut rng),
            Err(ChaffError::BucketTooLarge(MAX_BUCKET_BYTES + 1))
        );

        // Corrupt header
        let mut corrupt = chaff.clone();
        corrupt[0] = 0x00;
        assert_eq!(decode_chaff_frame(&corrupt), Err(ChaffError::InvalidMagic(0x00)));

        let mut bad_flag = chaff.clone();
        bad_flag[1] = 0x99;
        assert_eq!(decode_chaff_frame(&bad_flag), Err(ChaffError::InvalidFlag(0x99)));
    }

    #[test]
    fn ipv4_udp_chaff_wrap_unwrap_and_checksum() {
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let frame = encode_real_frame(b"inner-payload", &DEFAULT_BUCKETS, &mut rng).unwrap();
        let pkt = wrap_chaff_in_ipv4_udp(
            &frame,
            [10, 66, 0, 2],
            [10, 66, 0, 1],
            51821,
            CHAFF_INNER_UDP_PORT,
        );
        // Valid IPv4 header checksum evaluates to 0 when summed across full 20-byte header
        assert_eq!(ipv4_header_checksum(&pkt[..20]), 0);
        let unwrapped = unwrap_chaff_from_ipv4_udp(&pkt).expect("unwrap valid UDP");
        assert_eq!(unwrapped, frame.as_slice());

        // Non-UDP packet, non-chaff UDP dst port, fragmented IPv4, & short buffer rejected
        let mut tcp_pkt = pkt.clone();
        tcp_pkt[9] = 6;
        assert!(unwrap_chaff_from_ipv4_udp(&tcp_pkt).is_none());
        let mut other_udp = pkt.clone();
        other_udp[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert!(unwrap_chaff_from_ipv4_udp(&other_udp).is_none());
        let mut frag_udp = pkt.clone();
        frag_udp[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
        assert!(unwrap_chaff_from_ipv4_udp(&frag_udp).is_none());
        assert!(unwrap_chaff_from_ipv4_udp(&pkt[..10]).is_none());
    }

    #[test]
    fn app_config_sanitize_clamps_extreme_values() {
        let mut cfg = AppConfig::default();
        cfg.wifi.rssi_floor_dbm = i32::MIN;
        cfg.em_shield.lsb_dithering_bits = 99;
        cfg.em_shield.lsb_intensity = f32::NAN;
        cfg.em_shield.bus_masking_intensity = 99.0;
        cfg.traffic_morph.bandwidth_cap_kbps = 0;
        cfg.bluetooth.idle_timeout_secs = 1;
        cfg.sanitize();

        assert_eq!(cfg.wifi.rssi_floor_dbm, -95);
        assert_eq!(cfg.em_shield.lsb_dithering_bits, 2);
        assert!((cfg.em_shield.lsb_intensity - 0.75).abs() < f32::EPSILON);
        assert!((cfg.em_shield.bus_masking_intensity - 1.0).abs() < f32::EPSILON);
        assert_eq!(cfg.traffic_morph.bandwidth_cap_kbps, 16);
        assert_eq!(cfg.bluetooth.idle_timeout_secs, 30);
    }
}
