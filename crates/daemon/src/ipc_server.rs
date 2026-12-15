use std::sync::Arc;
use std::time::Duration;

use noisy_crap_core::PlatformError;
use noisy_crap_ipc::{
    decode_frame, encode_frame, CodecError, IpcEnvelope, IpcErrorCode, IpcEvent, IpcMessage,
    IpcRequest, IpcResponse, PROTOCOL_VERSION,
};
#[cfg(not(target_os = "windows"))]
use noisy_crap_ipc::DEFAULT_LINUX_SOCKET;
#[cfg(target_os = "windows")]
use noisy_crap_ipc::DEFAULT_WINDOWS_PIPE;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use crate::policy::DaemonController;

const MAX_IPC_CLIENTS: usize = 32;

/// Default OS-native local IPC endpoint.
pub fn default_ipc_endpoint() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        DEFAULT_WINDOWS_PIPE
    }
    #[cfg(not(target_os = "windows"))]
    {
        DEFAULT_LINUX_SOCKET
    }
}

/// Run the local IPC server until `shutdown` flips to `true`.
#[cfg(target_os = "windows")]
pub async fn run_ipc_server(
    endpoint: String,
    controller: Arc<DaemonController>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&endpoint)?;
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CLIENTS));

    info!(%endpoint, "Windows Named Pipe IPC server listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("IPC server shutting down");
                    break;
                }
            }
            connect_res = server.connect() => {
                match connect_res {
                    Ok(()) => {
                        let client_pipe = server;
                        server = ServerOptions::new()
                            .reject_remote_clients(true)
                            .create(&endpoint)?;

                        if let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() {
                            let ctrl = Arc::clone(&controller);
                            let sd = shutdown.clone();
                            tokio::spawn(async move {
                                handle_client(client_pipe, ctrl, sd, permit).await;
                            });
                        } else {
                            warn!("IPC client limit reached; dropping excess Named Pipe connection");
                            drop(client_pipe);
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Named Pipe connect failed; recreating pipe instance");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        server = ServerOptions::new()
                            .reject_remote_clients(true)
                            .create(&endpoint)?;
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
pub async fn run_ipc_server(
    endpoint: String,
    controller: Arc<DaemonController>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;
    use tokio::net::UnixListener;

    let sock_path = Path::new(&endpoint);
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    match std::fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(sock_path)?;
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to replace non-socket path at IPC endpoint {}",
                        sock_path.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(sock_path)?;
    let raw_mode = std::env::var("NOISY_CRAP_SOCKET_MODE")
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0o"), 8).ok())
        .unwrap_or(0o660);
    let masked = raw_mode & 0o660;
    let mode = if masked == 0 { 0o660 } else { masked };
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(mode))?;
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CLIENTS));

    info!(%endpoint, mode = format_args!("{mode:o}"), "Linux Unix Domain Socket IPC server listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("IPC server shutting down");
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        if let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() {
                            let ctrl = Arc::clone(&controller);
                            let sd = shutdown.clone();
                            tokio::spawn(async move {
                                handle_client(stream, ctrl, sd, permit).await;
                            });
                        } else {
                            warn!("IPC client limit reached; dropping excess Unix socket connection");
                            drop(stream);
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Unix Domain Socket accept failed");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(sock_path);
    Ok(())
}

#[cfg(not(any(target_os = "windows", unix)))]
pub async fn run_ipc_server(
    _endpoint: String,
    _controller: Arc<DaemonController>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
    Ok(())
}

async fn handle_client<S>(
    stream: S,
    controller: Arc<DaemonController>,
    mut shutdown: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<IpcEnvelope>(64);
    let (client_closed_tx, client_closed_rx) = watch::channel(false);

    let writer_task = tokio::spawn(async move {
        while let Some(env) = rx.recv().await {
            match encode_frame(&env) {
                Ok(bytes) => {
                    let write_res = tokio::time::timeout(Duration::from_secs(5), async {
                        writer.write_all(&bytes).await?;
                        writer.flush().await
                    })
                    .await;
                    if !matches!(write_res, Ok(Ok(()))) {
                        break;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "failed to encode outbound IPC envelope");
                }
            }
        }
    });

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let mut subscribed = false;

    'conn: loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break 'conn;
                }
            }
            read_res = reader.read(&mut chunk) => {
                match read_res {
                    Ok(0) => break 'conn,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        loop {
                            match decode_frame(&buf) {
                                Ok((env, consumed)) => {
                                    buf.drain(..consumed);
                                    if let IpcMessage::Request(req) = env.payload {
                                        if let IpcRequest::SubscribeEvents { telemetry_interval_ms } = req {
                                            if !subscribed {
                                                subscribed = true;
                                                spawn_event_pump(
                                                    Arc::clone(&controller),
                                                    tx.clone(),
                                                    telemetry_interval_ms,
                                                    client_closed_rx.clone(),
                                                    shutdown.clone(),
                                                );
                                            }
                                            if tx.send(IpcEnvelope::new(
                                                env.id,
                                                IpcMessage::Response(IpcResponse::Ack),
                                            )).await.is_err() {
                                                break 'conn;
                                            }
                                        } else {
                                            let resp = dispatch_request(&controller, req).await;
                                            if tx
                                                .send(IpcEnvelope::new(env.id, IpcMessage::Response(resp)))
                                                .await
                                                .is_err()
                                            {
                                                break 'conn;
                                            }
                                        }
                                    }
                                }
                                Err(CodecError::IncompleteFrame) => break,
                                Err(err) => {
                                    warn!(error = %err, "invalid IPC frame from client");
                                    let _ = tx.send(IpcEnvelope::new(
                                        0,
                                        IpcMessage::Response(IpcResponse::Error {
                                            code: IpcErrorCode::InvalidRequest,
                                            message: err.to_string(),
                                        }),
                                    )).await;
                                    buf.clear();
                                    break 'conn;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "IPC client read ended");
                        break 'conn;
                    }
                }
            }
        }
    }

    let _ = client_closed_tx.send(true);
    drop(tx);
    let _ = writer_task.await;
}

fn spawn_event_pump(
    controller: Arc<DaemonController>,
    tx: mpsc::Sender<IpcEnvelope>,
    telemetry_interval_ms: u32,
    mut client_closed: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval_ms = u64::from(telemetry_interval_ms.clamp(250, 10_000));
    tokio::spawn(async move {
        let mut rx = controller.subscribe_events();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = client_closed.changed() => {
                    if *client_closed.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let snap = controller.telemetry().await;
                    let env = IpcEnvelope::new(0, IpcMessage::Event(IpcEvent::TelemetryTick(snap)));
                    if tx.send(env).await.is_err() {
                        break;
                    }
                }
                ev = rx.recv() => {
                    match ev {
                        Ok(event) => {
                            let env = IpcEnvelope::new(0, IpcMessage::Event(event));
                            if tx.send(env).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            debug!(skipped, "IPC subscriber lagged on broadcast channel");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });
}

async fn dispatch_request(controller: &DaemonController, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PROTOCOL_VERSION,
            os: controller.capabilities().os_name.clone(),
        },
        IpcRequest::GetSnapshot => IpcResponse::Snapshot(controller.snapshot().await),
        IpcRequest::SetSecurityMode(mode) => map_result(controller.set_security_mode(mode).await),
        IpcRequest::UpdateWifiConfig(wifi) => map_result(controller.update_wifi_config(wifi).await),
        IpcRequest::UpdateEmConfig(em) => map_result(controller.update_em_config(em).await),
        IpcRequest::UpdateTrafficConfig(tm) => {
            map_result(controller.update_traffic_config(tm).await)
        }
        IpcRequest::ImportVpsWireGuardConfig { conf_text } => {
            map_result(controller.import_vps_wireguard_config(&conf_text).await)
        }
        IpcRequest::UpdateBluetoothConfig(bt) => {
            map_result(controller.update_bluetooth_config(bt).await)
        }
        IpcRequest::TriggerBluetoothPairing { duration_secs } => {
            map_result(controller.trigger_bluetooth_pairing(duration_secs).await)
        }
        IpcRequest::UpdateWatchlist(rules) => map_result(controller.update_watchlist(rules).await),
        IpcRequest::SubscribeEvents { .. } => IpcResponse::Ack,
    }
}

fn map_result(res: Result<(), PlatformError>) -> IpcResponse {
    match res {
        Ok(()) => IpcResponse::Ack,
        Err(err) => {
            let code = match &err {
                PlatformError::PermissionDenied(_) => IpcErrorCode::PermissionDenied,
                PlatformError::UnsupportedCapability(_) => IpcErrorCode::UnsupportedOperation,
                PlatformError::DriverRejected(_) => IpcErrorCode::DriverRejected,
                PlatformError::InvalidConfig(_) => IpcErrorCode::InvalidRequest,
                _ => IpcErrorCode::InternalError,
            };
            IpcResponse::Error {
                code,
                message: err.to_string(),
            }
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use noisy_crap_ipc::{
        BluetoothRadioState, SecurityLevel, SecurityMode, SensitiveAppRule, WifiBandPreference,
    };
    use noisy_crap_win::{
        WinBluetoothGuard, WinEmShield, WinRfController, WinTrafficMorpher, WinWindowWatcher,
    };
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

    use super::*;
    use crate::config_store::ConfigStore;

    static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    async fn connect_pipe(endpoint: &str) -> NamedPipeClient {
        for _ in 0..40 {
            match ClientOptions::new().open(endpoint) {
                Ok(client) => return client,
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
        ClientOptions::new().open(endpoint).expect("connect test pipe")
    }

    async fn read_envelope(
        client: &mut NamedPipeClient,
        buf: &mut Vec<u8>,
    ) -> IpcEnvelope {
        let mut tmp = [0u8; 4096];
        loop {
            match decode_frame(buf) {
                Ok((env, consumed)) => {
                    buf.drain(..consumed);
                    return env;
                }
                Err(CodecError::IncompleteFrame) => {
                    let n = client.read(&mut tmp).await.expect("read pipe");
                    assert!(n > 0, "pipe closed unexpectedly");
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("unexpected decode error: {err}"),
            }
        }
    }

    async fn send_req(
        client: &mut NamedPipeClient,
        buf: &mut Vec<u8>,
        id: u64,
        req: IpcRequest,
    ) -> (IpcResponse, Vec<IpcEvent>) {
        let bytes = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(req))).unwrap();
        client.write_all(&bytes).await.unwrap();
        client.flush().await.unwrap();

        let mut events = Vec::new();
        loop {
            let env = read_envelope(client, buf).await;
            match env.payload {
                IpcMessage::Response(resp) if env.id == id => return (resp, events),
                IpcMessage::Event(ev) => events.push(ev),
                other => panic!("unexpected IPC message: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn named_pipe_end_to_end_requests_and_events() {
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let endpoint = format!(r"\\.\pipe\noisy-crap-test-{}-{seq}", std::process::id());
        let dir = std::env::temp_dir().join(format!("noisy-crap-ipc-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let store = ConfigStore::new(dir.join("config.json"));
        let backend = noisy_crap_core::PlatformBackend {
            os_name: "windows".to_string(),
            em_shield: Arc::new(WinEmShield::default()),
            rf_controller: Arc::new(WinRfController::new_test_safe()),
            traffic_morpher: Arc::new(WinTrafficMorpher::new_test_safe(None)),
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

        // 1. Ping
        let (resp, _) = send_req(&mut client, &mut buf, 1, IpcRequest::Ping).await;
        assert!(matches!(
            resp,
            IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));

        // 2. Subscribe to events
        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            2,
            IpcRequest::SubscribeEvents {
                telemetry_interval_ms: 250,
            },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // 3. Switch to Manual Level 2 -> expect Ack + ConfigUpdated + SecurityStateChanged
        let (resp, mut seen_events) = send_req(
            &mut client,
            &mut buf,
            3,
            IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
                SecurityLevel::Level2PhantomMode,
            )),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        // Drain a bit more until we observe SecurityStateChanged and TelemetryTick
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let has_state = seen_events.iter().any(|e| {
                matches!(
                    e,
                    IpcEvent::SecurityStateChanged {
                        current: SecurityLevel::Level2PhantomMode,
                        ..
                    }
                )
            });
            let has_tick = seen_events
                .iter()
                .any(|e| matches!(e, IpcEvent::TelemetryTick(_)));
            if has_state && has_tick {
                break;
            }
            let ev_env = tokio::time::timeout(
                Duration::from_millis(500),
                read_envelope(&mut client, &mut buf),
            )
            .await
            .expect("timeout waiting for daemon events");
            if let IpcMessage::Event(ev) = ev_env.payload {
                seen_events.push(ev);
            }
        }
        assert!(seen_events.iter().any(|e| matches!(
            e,
            IpcEvent::SecurityStateChanged {
                current: SecurityLevel::Level2PhantomMode,
                ..
            }
        )));
        assert!(seen_events
            .iter()
            .any(|e| matches!(e, IpcEvent::TelemetryTick(_))));

        // 4. Update Wi-Fi band + EM config + Bluetooth pairing + Watchlist + WireGuard import
        let mut snap = match send_req(&mut client, &mut buf, 4, IpcRequest::GetSnapshot).await.0 {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert_eq!(snap.telemetry.active_level, SecurityLevel::Level2PhantomMode);
        assert!(snap.telemetry.em_shield.overlay_active);

        snap.config.wifi.band_preference = WifiBandPreference::Band5GhzOnly;
        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            5,
            IpcRequest::UpdateWifiConfig(snap.config.wifi.clone()),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            6,
            IpcRequest::TriggerBluetoothPairing { duration_secs: 45 },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let valid_wg = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = 203.0.113.10:51820\n";
        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            7,
            IpcRequest::ImportVpsWireGuardConfig {
                conf_text: valid_wg.to_string(),
            },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            8,
            IpcRequest::ImportVpsWireGuardConfig {
                conf_text: "not-valid".to_string(),
            },
        )
        .await;
        assert!(matches!(
            resp,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ));

        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            9,
            IpcRequest::UpdateWatchlist(vec![SensitiveAppRule {
                id: "custom".into(),
                process_name: Some("cmd.exe".into()),
                title_contains: None,
                enabled: true,
            }]),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let final_snap = match send_req(&mut client, &mut buf, 10, IpcRequest::GetSnapshot).await.0 {
            IpcResponse::Snapshot(s) => s,
            other => panic!("expected Snapshot, got {other:?}"),
        };
        assert_eq!(
            final_snap.config.wifi.band_preference,
            WifiBandPreference::Band5GhzOnly
        );
        assert_eq!(
            final_snap.telemetry.bluetooth.radio_state,
            BluetoothRadioState::PairingWindowOpen
        );
        assert!(final_snap.config.traffic_morph.vps_peer.is_some());
        assert_eq!(final_snap.config.sensitive_apps.len(), 1);

        let _ = sd_tx.send(true);
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use noisy_crap_core::PlatformBackend;
    use noisy_crap_ipc::{SecurityLevel, SecurityMode};
    use tokio::net::UnixStream;

    use super::*;
    use crate::config_store::ConfigStore;

    static SOCK_SEQ: AtomicU64 = AtomicU64::new(1);

    async fn read_envelope(client: &mut UnixStream, buf: &mut Vec<u8>) -> IpcEnvelope {
        let mut tmp = [0u8; 4096];
        loop {
            match decode_frame(buf) {
                Ok((env, consumed)) => {
                    buf.drain(..consumed);
                    return env;
                }
                Err(CodecError::IncompleteFrame) => {
                    let n = client.read(&mut tmp).await.expect("read unix socket");
                    assert!(n > 0, "unix socket closed unexpectedly");
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => panic!("unexpected decode error: {err}"),
            }
        }
    }

    async fn send_req(
        client: &mut UnixStream,
        buf: &mut Vec<u8>,
        id: u64,
        req: IpcRequest,
    ) -> (IpcResponse, Vec<IpcEvent>) {
        let bytes = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(req))).unwrap();
        client.write_all(&bytes).await.unwrap();
        client.flush().await.unwrap();

        let mut events = Vec::new();
        loop {
            let env = tokio::time::timeout(Duration::from_secs(4), read_envelope(client, buf))
                .await
                .expect("timed out reading unix socket response");
            match env.payload {
                IpcMessage::Response(resp) if env.id == id => return (resp, events),
                IpcMessage::Event(ev) => events.push(ev),
                other => panic!("unexpected IPC message: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn unix_socket_end_to_end_requests_and_events() {
        let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("noisy-crap-uds-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let endpoint = dir.join("daemon.sock").to_string_lossy().to_string();

        let store = ConfigStore::new(dir.join("config.json"));
        let backend = PlatformBackend {
            os_name: "linux".to_string(),
            ..noisy_crap_linux::build_linux_backend()
        };
        let controller = DaemonController::new(backend, store);
        controller.initialize().await;

        let (sd_tx, sd_rx) = watch::channel(false);
        let server_task = tokio::spawn(run_ipc_server(
            endpoint.clone(),
            Arc::clone(&controller),
            sd_rx,
        ));

        let mut client = loop {
            match UnixStream::connect(&endpoint).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let mut buf = Vec::new();

        let (resp, _) = send_req(&mut client, &mut buf, 1, IpcRequest::Ping).await;
        assert!(matches!(
            resp,
            IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));

        let (resp, _) = send_req(
            &mut client,
            &mut buf,
            2,
            IpcRequest::SubscribeEvents {
                telemetry_interval_ms: 250,
            },
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        let (resp, mut seen_events) = send_req(
            &mut client,
            &mut buf,
            3,
            IpcRequest::SetSecurityMode(SecurityMode::ManualOverride(
                SecurityLevel::Level1PublicShield,
            )),
        )
        .await;
        assert_eq!(resp, IpcResponse::Ack);

        tokio::time::sleep(Duration::from_millis(320)).await;
        let (_resp, more_events) = send_req(&mut client, &mut buf, 4, IpcRequest::GetSnapshot).await;
        seen_events.extend(more_events);
        assert!(seen_events
            .iter()
            .any(|e| matches!(e, IpcEvent::TelemetryTick(_))));

        let _ = sd_tx.send(true);
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        assert!(!std::path::Path::new(&endpoint).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
