use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use noisy_crap_ipc::{
    decode_frame, encode_frame, CodecError, IpcEnvelope, IpcEvent, IpcMessage, IpcRequest,
    IpcResponse, PROTOCOL_VERSION,
};
#[cfg(not(target_os = "windows"))]
use noisy_crap_ipc::DEFAULT_LINUX_SOCKET;
#[cfg(target_os = "windows")]
use noisy_crap_ipc::DEFAULT_WINDOWS_PIPE;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

static REQ_ID: AtomicU64 = AtomicU64::new(1);

/// Metadata describing the local IPC endpoint used to talk to `noisy-crap-daemon`.
#[derive(Debug, Clone, Serialize)]
pub struct IpcMetadata {
    pub protocol_version: u16,
    pub endpoint: String,
    pub os: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionPayload {
    pub connected: bool,
    pub message: Option<String>,
}

pub fn local_ipc_metadata() -> IpcMetadata {
    #[cfg(target_os = "windows")]
    let (default_ep, os) = (DEFAULT_WINDOWS_PIPE, "windows");
    #[cfg(not(target_os = "windows"))]
    let (default_ep, os) = (DEFAULT_LINUX_SOCKET, std::env::consts::OS);

    let endpoint = std::env::var("NOISY_CRAP_IPC_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_ep.to_string());

    IpcMetadata {
        protocol_version: PROTOCOL_VERSION,
        endpoint,
        os: os.to_string(),
    }
}

pub fn default_endpoint() -> String {
    local_ipc_metadata().endpoint
}

async fn send_request_over_stream<S>(
    stream: &mut S,
    request: IpcRequest,
) -> Result<IpcResponse, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id = REQ_ID.fetch_add(1, Ordering::Relaxed);
    let bytes = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(request)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| format!("IPC write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("IPC flush failed: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match decode_frame(&buf) {
            Ok((env, consumed)) => {
                buf.drain(..consumed);
                if env.id == id {
                    if let IpcMessage::Response(resp) = env.payload {
                        return Ok(resp);
                    }
                }
            }
            Err(CodecError::IncompleteFrame) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err("IPC response timed out".to_string());
                }
                let n = tokio::time::timeout(remaining, stream.read(&mut tmp))
                    .await
                    .map_err(|_| "IPC read timed out".to_string())?
                    .map_err(|e| format!("IPC read failed: {e}"))?;
                if n == 0 {
                    return Err("IPC channel closed by daemon".to_string());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(format!("IPC decode failed: {err}")),
        }
    }
}

async fn pump_event_stream<S>(app: &AppHandle, stream: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id = REQ_ID.fetch_add(1, Ordering::Relaxed);
    let sub = IpcEnvelope::new(
        id,
        IpcMessage::Request(IpcRequest::SubscribeEvents {
            telemetry_interval_ms: 1000,
        }),
    );
    let Ok(bytes) = encode_frame(&sub) else {
        return;
    };
    if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let _ = app.emit(
        "daemon://connection",
        ConnectionPayload {
            connected: true,
            message: None,
        },
    );

    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        match decode_frame(&buf) {
            Ok((env, consumed)) => {
                buf.drain(..consumed);
                if let IpcMessage::Event(ev) = env.payload {
                    match ev {
                        IpcEvent::TelemetryTick(t) => {
                            let _ = app.emit("daemon://telemetry", t);
                        }
                        IpcEvent::SecurityStateChanged {
                            previous,
                            current,
                            reason,
                        } => {
                            let _ = app.emit(
                                "daemon://state-changed",
                                serde_json::json!({
                                    "previous": previous,
                                    "current": current,
                                    "reason": reason
                                }),
                            );
                        }
                        IpcEvent::ConfigUpdated(cfg) => {
                            let _ = app.emit("daemon://config-updated", cfg);
                        }
                        IpcEvent::SecurityAlert {
                            severity,
                            code,
                            message,
                        } => {
                            let _ = app.emit(
                                "daemon://alert",
                                serde_json::json!({
                                    "severity": severity,
                                    "code": code,
                                    "message": message
                                }),
                            );
                        }
                    }
                }
            }
            Err(CodecError::IncompleteFrame) => match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            },
            Err(_) => break,
        }
    }
}

/// Send one request over the local IPC pipe/socket and wait for the correlated `IpcResponse`.
#[cfg(target_os = "windows")]
pub async fn send_request(endpoint: &str, request: IpcRequest) -> Result<IpcResponse, String> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let mut client = {
        let mut last_err = None;
        let mut opened = None;
        for _ in 0..10 {
            match ClientOptions::new().open(endpoint) {
                Ok(c) => {
                    opened = Some(c);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        opened.ok_or_else(|| {
            format!(
                "daemon unavailable at {endpoint}: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "open failed".into())
            )
        })?
    };

    send_request_over_stream(&mut client, request).await
}

/// Send one request over the local Linux Unix Domain Socket and wait for the correlated `IpcResponse`.
#[cfg(unix)]
pub async fn send_request(endpoint: &str, request: IpcRequest) -> Result<IpcResponse, String> {
    use tokio::net::UnixStream;

    let mut last_err = None;
    let mut connected = None;
    for _ in 0..10 {
        match UnixStream::connect(endpoint).await {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let mut client = connected.ok_or_else(|| {
        format!(
            "daemon unavailable at {endpoint}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connect failed".into())
        )
    })?;

    send_request_over_stream(&mut client, request).await
}

#[cfg(not(any(target_os = "windows", unix)))]
pub async fn send_request(_endpoint: &str, _request: IpcRequest) -> Result<IpcResponse, String> {
    Err("Unsupported platform for local daemon IPC".to_string())
}

/// Maintain a persistent background subscription to daemon events and forward them to the WebView.
pub fn spawn_event_subscriber(app: AppHandle, endpoint: String) {
    tauri::async_runtime::spawn(async move {
        #[cfg(target_os = "windows")]
        {
            use tokio::net::windows::named_pipe::ClientOptions;

            loop {
                let Ok(mut client) = ClientOptions::new().open(&endpoint) else {
                    let _ = app.emit(
                        "daemon://connection",
                        ConnectionPayload {
                            connected: false,
                            message: Some("Daemon offline — retrying local pipe".to_string()),
                        },
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                };

                pump_event_stream(&app, &mut client).await;

                let _ = app.emit(
                    "daemon://connection",
                    ConnectionPayload {
                        connected: false,
                        message: Some("Daemon connection lost — reconnecting".to_string()),
                    },
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }

        #[cfg(unix)]
        {
            use tokio::net::UnixStream;

            loop {
                let Ok(mut client) = UnixStream::connect(&endpoint).await else {
                    let _ = app.emit(
                        "daemon://connection",
                        ConnectionPayload {
                            connected: false,
                            message: Some("Daemon offline — retrying local Unix socket".to_string()),
                        },
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                };

                pump_event_stream(&app, &mut client).await;

                let _ = app.emit(
                    "daemon://connection",
                    ConnectionPayload {
                        connected: false,
                        message: Some("Daemon connection lost — reconnecting".to_string()),
                    },
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }

        #[cfg(not(any(target_os = "windows", unix)))]
        {
            let _ = (&app, &endpoint);
        }
    });
}
