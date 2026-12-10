#[cfg(target_os = "windows")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
#[cfg(target_os = "windows")]
use std::time::Duration;

use async_trait::async_trait;
use noisy_crap_core::{
    BluetoothGuard, EmShield, PlatformBackend, PlatformResult, RfController, TrafficMorpher,
    WindowWatcher,
};
use noisy_crap_daemon::config_store::ConfigStore;
#[cfg(target_os = "windows")]
use noisy_crap_daemon::ipc_server::run_ipc_server;
use noisy_crap_daemon::policy::DaemonController;
#[cfg(target_os = "windows")]
use noisy_crap_ipc::{
    decode_frame, encode_frame, DecoyScope, IpcEnvelope, IpcEvent, IpcMessage, IpcRequest,
    IpcResponse, SecurityLevel, SecurityMode, ServerlessMorphConfig, TrafficMorphMode,
};
use noisy_crap_ipc::{
    ActiveWindowInfo, BluetoothCapabilities, BluetoothConfig, BluetoothRadioState, BluetoothStatus,
    EmCapabilities, EmShieldConfig, EmShieldStatus, OverlayTarget, RfCapabilities,
    TrafficCapabilities, TrafficMorphConfig, TrafficMorphStatus, TxPowerState, TxPowerTarget,
    WifiBandPreference, WifiMetrics,
};
#[cfg(target_os = "windows")]
use noisy_crap_win::{
    WinBluetoothGuard, WinEmShield, WinRfController, WinTrafficMorpher, WinWindowWatcher,
};
#[cfg(target_os = "windows")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "windows")]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
#[cfg(target_os = "windows")]
use tokio::net::UdpSocket;
use tokio::sync::watch;

static E2E_SEQ: AtomicUsize = AtomicUsize::new(1);

#[cfg(target_os = "windows")]
async fn connect_pipe(endpoint: &str) -> NamedPipeClient {
    for _ in 0..30 {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return client,
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    ClientOptions::new()
        .open(endpoint)
        .expect("connect to daemon E2E Named Pipe")
}

#[cfg(target_os = "windows")]
async fn read_envelope(client: &mut NamedPipeClient, buf: &mut Vec<u8>) -> IpcEnvelope {
    loop {
        if !buf.is_empty() {
            match decode_frame(buf) {
                Ok((env, consumed)) => {
                    buf.drain(..consumed);
                    return env;
                }
                Err(noisy_crap_ipc::CodecError::IncompleteFrame) => {}
                Err(err) => panic!("invalid IPC frame in E2E test: {err}"),
            }
        }
        let mut chunk = [0u8; 4096];
        let n = client
            .read(&mut chunk)
            .await
            .expect("read from Named Pipe");
        assert!(n > 0, "Named Pipe closed unexpectedly");
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(target_os = "windows")]
async fn send_req(
    client: &mut NamedPipeClient,
    buf: &mut Vec<u8>,
    id: u64,
    req: IpcRequest,
) -> (IpcResponse, Vec<IpcEvent>) {
    let frame = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(req))).unwrap();
    client.write_all(&frame).await.unwrap();
    client.flush().await.unwrap();

    let mut events = Vec::new();
    loop {
        let env = tokio::time::timeout(Duration::from_secs(5), read_envelope(client, buf))
            .await
            .expect("timed out waiting for IPC response");
        match env.payload {
            IpcMessage::Response(resp) if env.id == id => return (resp, events),
            IpcMessage::Event(ev) => events.push(ev),
            other => panic!("unexpected IPC envelope: {other:?}"),
        }
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn e2e_full_lifecycle_level0_level1_level2_over_named_pipe() {
    let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
    let endpoint = format!(r"\\.\pipe\noisy-crap-e2e-{}-{seq}", std::process::id());
    let dir = std::env::temp_dir().join(format!("noisy-crap-e2e-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let decoy_sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback decoy sink");
    let sink_addr: SocketAddr = decoy_sink.local_addr().unwrap();

    let store = ConfigStore::new(dir.join("config.json"));
    let backend = PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::new_test_safe()),
        traffic_morpher: Arc::new(WinTrafficMorpher::new_test_safe(Some(sink_addr))),
        bluetooth_guard: Arc::new(WinBluetoothGuard::new_test_safe()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    };

    let controller = DaemonController::new(backend, store);
    controller.initialize().await;

    let (sd_tx, sd_rx) = watch::channel(false);
    let server_task = tokio::spawn(run_ipc_server(
        endpoint.clone(),
        Arc::clone(&controller),
        sd_rx,
    ));

    let mut client = connect_pipe(&endpoint).await;
    let mut buf = Vec::new();

    // 1. Subscribe for live pushed events
    let (resp, _) = send_req(
        &mut client,
        &mut buf,
        1,
        IpcRequest::SubscribeEvents {
            telemetry_interval_ms: 200,
        },
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);

    // 2. Lock Level 0 Dormant
    let (resp, _) = send_req(
        &mut client,
        &mut buf,
        2,
        IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
            SecurityLevel::Level0Dormant,
        )),
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);

    let snap_l0 = match send_req(&mut client, &mut buf, 3, IpcRequest::GetSnapshot).await.0 {
        IpcResponse::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(
        snap_l0.telemetry.active_level,
        SecurityLevel::Level0Dormant
    );
    assert!(!snap_l0.telemetry.em_shield.overlay_active);
    assert!(!snap_l0.telemetry.em_shield.bus_masking_active);
    assert!(!snap_l0.telemetry.traffic_morph.active);

    // 3. Transition to Level 1 Public Shield
    let (resp, mut events) = send_req(
        &mut client,
        &mut buf,
        4,
        IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
            SecurityLevel::Level1PublicShield,
        )),
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);

    let snap_l1 = match send_req(&mut client, &mut buf, 5, IpcRequest::GetSnapshot).await.0 {
        IpcResponse::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(
        snap_l1.telemetry.active_level,
        SecurityLevel::Level1PublicShield
    );
    assert!(!snap_l1.telemetry.em_shield.overlay_active);
    assert!(!snap_l1.telemetry.traffic_morph.active);

    // 4. Arm Level 2 EM Shield (LSB + Edge Softening + Bus Masking) + Mode B Traffic Morphing
    let em_cfg = EmShieldConfig {
        bus_masking_enabled: true,
        bus_masking_intensity: 0.25,
        ..EmShieldConfig::default()
    };
    let (resp, ev) = send_req(&mut client, &mut buf, 6, IpcRequest::UpdateEmConfig(em_cfg)).await;
    assert_eq!(resp, IpcResponse::Ack);
    events.extend(ev);

    let traffic_cfg = TrafficMorphConfig {
        enabled: true,
        mode: TrafficMorphMode::ServerlessFallback,
        bandwidth_cap_kbps: 256,
        vps_peer: None,
        serverless: ServerlessMorphConfig {
            tls_record_padding: true,
            local_decoy_noise: true,
            decoy_scope: DecoyScope::LanDummyBursts,
        },
    };
    let (resp, ev) = send_req(
        &mut client,
        &mut buf,
        7,
        IpcRequest::UpdateTrafficConfig(traffic_cfg),
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);
    events.extend(ev);

    let (resp, ev) = send_req(
        &mut client,
        &mut buf,
        8,
        IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
            SecurityLevel::Level2PhantomMode,
        )),
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);
    events.extend(ev);

    // Let overlay render & Mode B decoy burst engine emit a few loopback bursts + telemetry tick
    tokio::time::sleep(Duration::from_millis(320)).await;

    let (resp, ev) = send_req(&mut client, &mut buf, 9, IpcRequest::GetSnapshot).await;
    events.extend(ev);
    let snap_l2 = match resp {
        IpcResponse::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(
        snap_l2.telemetry.active_level,
        SecurityLevel::Level2PhantomMode
    );
    assert!(snap_l2.telemetry.em_shield.overlay_active);
    assert!(snap_l2.telemetry.em_shield.lsb_dithering_active);
    assert!(snap_l2.telemetry.em_shield.edge_softening_active);
    assert!(snap_l2.telemetry.em_shield.bus_masking_active);
    assert!(snap_l2.telemetry.traffic_morph.active);
    assert_eq!(
        snap_l2.telemetry.traffic_morph.mode,
        TrafficMorphMode::ServerlessFallback
    );
    assert!(
        snap_l2.telemetry.traffic_morph.chaff_packets_total > 0,
        "expected Mode B loopback decoy engine to emit chaff bursts at Level 2"
    );

    assert!(events.iter().any(|e| matches!(
        e,
        IpcEvent::SecurityStateChanged {
            current: SecurityLevel::Level2PhantomMode,
            ..
        }
    )));
    assert!(events
        .iter()
        .any(|e| matches!(e, IpcEvent::TelemetryTick(_))));

    // 5. Disarm back to Level 0 Dormant
    let (resp, _) = send_req(
        &mut client,
        &mut buf,
        10,
        IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
            SecurityLevel::Level0Dormant,
        )),
    )
    .await;
    assert_eq!(resp, IpcResponse::Ack);

    let snap_disarmed = match send_req(&mut client, &mut buf, 11, IpcRequest::GetSnapshot).await.0 {
        IpcResponse::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(
        snap_disarmed.telemetry.active_level,
        SecurityLevel::Level0Dormant
    );
    assert!(!snap_disarmed.telemetry.em_shield.overlay_active);
    assert!(!snap_disarmed.telemetry.em_shield.bus_masking_active);
    assert!(!snap_disarmed.telemetry.traffic_morph.active);

    controller.shutdown().await;
    let _ = sd_tx.send(true);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    let _ = std::fs::remove_dir_all(&dir);
}

struct StubEmShield;
#[async_trait]
impl EmShield for StubEmShield {
    async fn apply_config(&self, _: EmShieldConfig) -> PlatformResult<()> {
        Ok(())
    }
    async fn set_target(&self, _: OverlayTarget) -> PlatformResult<()> {
        Ok(())
    }
    async fn set_active(&self, _: bool) -> PlatformResult<()> {
        Ok(())
    }
    async fn status(&self) -> PlatformResult<EmShieldStatus> {
        Ok(EmShieldStatus::default())
    }
    fn capabilities(&self) -> EmCapabilities {
        EmCapabilities {
            overlay_supported: true,
            window_targeted_overlay: true,
            bus_masking_supported: true,
            backend_name: "stub-em".into(),
        }
    }
}

struct StubRfController;
#[async_trait]
impl RfController for StubRfController {
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
        Ok(WifiMetrics::default())
    }
    async fn set_band_preference(&self, _: WifiBandPreference) -> PlatformResult<()> {
        Ok(())
    }
    async fn set_tx_power(&self, _: TxPowerTarget) -> PlatformResult<TxPowerState> {
        Ok(TxPowerState::default())
    }
    async fn set_probe_suppression(&self, _: bool) -> PlatformResult<()> {
        Ok(())
    }
    async fn set_mac_randomization(&self, _: bool) -> PlatformResult<()> {
        Ok(())
    }
    fn capabilities(&self) -> RfCapabilities {
        RfCapabilities {
            tx_power_granularity: noisy_crap_ipc::TxPowerGranularity::CoarseSteps,
            min_dbm: None,
            max_dbm: None,
            band_locking_supported: true,
            probe_suppression_supported: true,
            mac_randomization_supported: true,
            backend_name: "stub-rf".into(),
        }
    }
}

struct StubTrafficMorpher;
#[async_trait]
impl TrafficMorpher for StubTrafficMorpher {
    async fn apply_config(&self, _: TrafficMorphConfig) -> PlatformResult<()> {
        Ok(())
    }
    async fn start(&self) -> PlatformResult<()> {
        Ok(())
    }
    async fn stop(&self) -> PlatformResult<()> {
        Ok(())
    }
    fn notify_activity_hint(&self) {}
    async fn status(&self) -> PlatformResult<TrafficMorphStatus> {
        Ok(TrafficMorphStatus::default())
    }
    fn capabilities(&self) -> TrafficCapabilities {
        TrafficCapabilities {
            vps_wireguard_supported: false,
            serverless_tls_padding_supported: false,
            serverless_decoy_supported: false,
            backend_name: "stub-traffic".into(),
        }
    }
}

struct StubWindowWatcher(watch::Sender<Option<ActiveWindowInfo>>);
#[async_trait]
impl WindowWatcher for StubWindowWatcher {
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
        Ok(None)
    }
    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
        Ok(self.0.subscribe())
    }
}

struct IdleBluetoothGuard {
    asleep: AtomicBool,
    idle_seconds: u64,
}

#[async_trait]
impl BluetoothGuard for IdleBluetoothGuard {
    async fn apply_policy(&self, _: BluetoothConfig) -> PlatformResult<()> {
        Ok(())
    }
    async fn allow_temporary_pairing(&self, _: u64) -> PlatformResult<()> {
        self.asleep.store(false, Ordering::SeqCst);
        Ok(())
    }
    async fn set_radio_sleep(&self, asleep: bool) -> PlatformResult<()> {
        self.asleep.store(asleep, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self) -> PlatformResult<BluetoothStatus> {
        let sleeping = self.asleep.load(Ordering::SeqCst);
        Ok(BluetoothStatus {
            radio_state: if sleeping {
                BluetoothRadioState::OffOrAsleep
            } else {
                BluetoothRadioState::CloakedNonDiscoverable
            },
            discoverable: false,
            connectable: false,
            le_secure_connections_enforced: true,
            active_connections: 0,
            idle_seconds: self.idle_seconds,
            pairing_window_remaining_secs: None,
        })
    }
    fn capabilities(&self) -> BluetoothCapabilities {
        BluetoothCapabilities {
            cloak_supported: true,
            radio_sleep_supported: true,
            le_secure_connections_enforcement: true,
            backend_name: "stub-bt".into(),
        }
    }
}

#[tokio::test]
async fn e2e_bluetooth_idle_auto_sleep_in_reconcile() {
    let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("noisy-crap-bt-e2e-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let store = ConfigStore::new(dir.join("config.json"));
    let bt_guard = Arc::new(IdleBluetoothGuard {
        asleep: AtomicBool::new(false),
        idle_seconds: 600,
    });
    let (win_tx, _win_rx) = watch::channel(None);
    let backend = PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(StubEmShield),
        rf_controller: Arc::new(StubRfController),
        traffic_morpher: Arc::new(StubTrafficMorpher),
        bluetooth_guard: bt_guard.clone(),
        window_watcher: Arc::new(StubWindowWatcher(win_tx)),
    };

    let controller = DaemonController::new(backend, store);
    controller.initialize().await;

    controller
        .update_bluetooth_config(BluetoothConfig {
            auto_cloak: true,
            enforce_le_secure_connections: true,
            auto_sleep_idle: true,
            idle_timeout_secs: 300,
        })
        .await
        .unwrap();

    let snap = controller.snapshot().await;
    assert_eq!(
        snap.telemetry.bluetooth.radio_state,
        BluetoothRadioState::OffOrAsleep
    );
    assert!(bt_guard.asleep.load(Ordering::SeqCst));

    let _ = std::fs::remove_dir_all(&dir);
}
