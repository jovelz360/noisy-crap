use noisy_crap_ipc::{DEFAULT_LINUX_SOCKET, DEFAULT_WINDOWS_PIPE, PROTOCOL_VERSION};
use serde::Serialize;

/// Metadata describing the local IPC endpoint used to talk to `noisy-crap-daemon`.
#[derive(Debug, Clone, Serialize)]
pub struct IpcMetadata {
    pub protocol_version: u16,
    pub endpoint: String,
    pub os: String,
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
