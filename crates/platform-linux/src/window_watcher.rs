use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, WindowWatcher};
use noisy_crap_ipc::ActiveWindowInfo;
use tokio::sync::watch;

/// Linux Release 2 Window Watcher stub (X11 `_NET_ACTIVE_WINDOW` / Wayland compositor IPC).
pub struct LinuxWindowWatcher {
    tx: watch::Sender<Option<ActiveWindowInfo>>,
}

impl Default for LinuxWindowWatcher {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self { tx }
    }
}

#[async_trait]
impl WindowWatcher for LinuxWindowWatcher {
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
        Ok(self.tx.borrow().clone())
    }

    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
        Ok(self.tx.subscribe())
    }
}
