use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    AppConfig, BluetoothConfig, EmShieldConfig, TrafficMorphConfig, WifiConfig,
};
use crate::state::{SecurityLevel, SecurityMode, SensitiveAppRule, TransitionReason};
use crate::telemetry::{DaemonStateSnapshot, TelemetrySnapshot};

/// Wire protocol version carried in every IPC envelope.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum serialized JSON payload per IPC frame (1 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Default Windows Named Pipe endpoint for the privileged background daemon.
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\noisy-crap-daemon";

/// Default Linux Unix Domain Socket endpoint for the privileged background daemon.
pub const DEFAULT_LINUX_SOCKET: &str = "/run/noisy-crap/daemon.sock";

/// Top-level versioned IPC message envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub version: u16,
    pub id: u64,
    pub payload: IpcMessage,
}

impl IpcEnvelope {
    /// Construct a new envelope pinned to `PROTOCOL_VERSION`.
    pub fn new(id: u64, payload: IpcMessage) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            payload,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum IpcMessage {
    Request(IpcRequest),
    Response(IpcResponse),
    Event(IpcEvent),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetSnapshot,
    SetSecurityMode(SecurityMode),
    UpdateWifiConfig(WifiConfig),
    UpdateEmConfig(EmShieldConfig),
    UpdateTrafficConfig(TrafficMorphConfig),
    ImportVpsWireGuardConfig { conf_text: String },
    UpdateBluetoothConfig(BluetoothConfig),
    TriggerBluetoothPairing { duration_secs: u64 },
    UpdateWatchlist(Vec<SensitiveAppRule>),
    SubscribeEvents { telemetry_interval_ms: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    InvalidRequest,
    UnsupportedOperation,
    PermissionDenied,
    DriverRejected,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        daemon_version: String,
        protocol_version: u16,
        os: String,
    },
    Snapshot(DaemonStateSnapshot),
    Ack,
    Error {
        code: IpcErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum IpcEvent {
    TelemetryTick(TelemetrySnapshot),
    SecurityStateChanged {
        previous: SecurityLevel,
        current: SecurityLevel,
        reason: TransitionReason,
    },
    ConfigUpdated(AppConfig),
    SecurityAlert {
        severity: AlertSeverity,
        code: String,
        message: String,
    },
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("incomplete IPC frame in buffer")]
    IncompleteFrame,
    #[error("IPC frame size {0} bytes exceeds limit of {MAX_IPC_FRAME_BYTES} bytes")]
    FrameTooLarge(usize),
    #[error("unsupported IPC protocol version {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u16),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Encode an `IpcEnvelope` as a 4-byte little-endian length prefix followed by UTF-8 JSON.
pub fn encode_frame(envelope: &IpcEnvelope) -> Result<Vec<u8>, CodecError> {
    let json = serde_json::to_vec(envelope)?;
    if json.len() > MAX_IPC_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(json.len()));
    }
    let len = json.len() as u32;
    let mut buf = Vec::with_capacity(4 + json.len());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&json);
    Ok(buf)
}

/// Decode one length-prefixed `IpcEnvelope` from `buf`, returning `(envelope, bytes_consumed)`.
pub fn decode_frame(buf: &[u8]) -> Result<(IpcEnvelope, usize), CodecError> {
    if buf.len() < 4 {
        return Err(CodecError::IncompleteFrame);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(len));
    }
    let total = 4 + len;
    if buf.len() < total {
        return Err(CodecError::IncompleteFrame);
    }
    let envelope: IpcEnvelope = serde_json::from_slice(&buf[4..total])?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion(envelope.version));
    }
    Ok((envelope, total))
}
