#[cfg(not(target_os = "windows"))]
use noisy_crap_ipc::DEFAULT_LINUX_SOCKET;
#[cfg(target_os = "windows")]
use noisy_crap_ipc::DEFAULT_WINDOWS_PIPE;

/// Local IPC server configuration (Named Pipe on Windows, Unix Domain Socket on Linux).
/// Listener and framing dispatch loop will be implemented in Stage 1.2.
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
