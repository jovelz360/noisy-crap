use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, WindowWatcher};
use noisy_crap_ipc::ActiveWindowInfo;
use tokio::sync::watch;

/// Windows Release 1 Active Window Watcher stub (`GetForegroundWindow` implemented in Stage 1.2).
pub struct WinWindowWatcher {
    tx: watch::Sender<Option<ActiveWindowInfo>>,
}

impl Default for WinWindowWatcher {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self { tx }
    }
}

#[async_trait]
impl WindowWatcher for WinWindowWatcher {
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
        Ok(self.tx.borrow().clone())
    }

    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
        Ok(self.tx.subscribe())
    }
}
