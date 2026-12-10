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
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    let (endpoint, os) = (DEFAULT_WINDOWS_PIPE, "windows");
    #[cfg(not(target_os = "windows"))]
    let (endpoint, os) = (DEFAULT_LINUX_SOCKET, std::env::consts::OS);

    IpcMetadata {
        protocol_version: PROTOCOL_VERSION,
        endpoint: endpoint.to_string(),
        os: os.to_string(),
    }
}

pub fn default_endpoint() -> String {
    local_ipc_metadata().endpoint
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

    let id = REQ_ID.fetch_add(1, Ordering::Relaxed);
    let bytes = encode_frame(&IpcEnvelope::new(id, IpcMessage::Request(request)))
        .map_err(|e| e.to_string())?;
    client
        .write_all(&bytes)
        .await
        .map_err(|e| format!("IPC write failed: {e}"))?;
    client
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
                let n = tokio::time::timeout(remaining, client.read(&mut tmp))
                    .await
                    .map_err(|_| "IPC read timed out".to_string())?
                    .map_err(|e| format!("IPC read failed: {e}"))?;
                if n == 0 {
                    return Err("IPC pipe closed by daemon".to_string());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(format!("IPC decode failed: {err}")),
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub async fn send_request(_endpoint: &str, _request: IpcRequest) -> Result<IpcResponse, String> {
    Err("Unix Domain Socket IPC client will be wired in Release 2 (Stage 2.1)".to_string())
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

                let id = REQ_ID.fetch_add(1, Ordering::Relaxed);
                let sub = IpcEnvelope::new(
                    id,
                    IpcMessage::Request(IpcRequest::SubscribeEvents {
                        telemetry_interval_ms: 1000,
                    }),
                );
                let Ok(bytes) = encode_frame(&sub) else {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                };
                if client.write_all(&bytes).await.is_err() || client.flush().await.is_err() {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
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
                        Err(CodecError::IncompleteFrame) => match client.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        },
                        Err(_) => break,
                    }
                }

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

        #[cfg(not(target_os = "windows"))]
        {
            let _ = (&app, &endpoint);
        }
    });
}
