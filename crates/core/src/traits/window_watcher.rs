use async_trait::async_trait;
use noisy_crap_ipc::ActiveWindowInfo;
use tokio::sync::watch;

use crate::error::PlatformResult;

/// Tracks the focused foreground window so Auto-Context mode can enter Level 2 instantaneously.
#[async_trait]
pub trait WindowWatcher: Send + Sync {
    /// Query the currently focused foreground window (process name, PID, title, native handle, rect).
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>>;

    /// Subscribe to focus/geometry changes so the Policy Engine reacts immediately with < 0.5% idle CPU.
    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>>;
}
