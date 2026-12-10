use async_trait::async_trait;
use noisy_crap_ipc::{BluetoothCapabilities, BluetoothConfig, BluetoothStatus};

use crate::error::PlatformResult;

/// Pillar 2 (Bluetooth): Zero-Leakage cloak, idle radio sleep, and LE Secure Connections enforcement.
#[async_trait]
pub trait BluetoothGuard: Send + Sync {
    /// Enforce non-discoverable/non-connectable state and LE Secure Connections policy.
    async fn apply_policy(&self, config: BluetoothConfig) -> PlatformResult<()>;

    /// Temporarily open discoverable/connectable pairing window when user explicitly clicks "Pair".
    async fn allow_temporary_pairing(&self, duration_secs: u64) -> PlatformResult<()>;

    /// Soft-block or wake the Bluetooth radio (used by idle-timeout auto-sleep).
    async fn set_radio_sleep(&self, asleep: bool) -> PlatformResult<()>;

    /// Current adapter state, idle duration, active connections, and security enforcement status.
    async fn status(&self) -> PlatformResult<BluetoothStatus>;

    fn capabilities(&self) -> BluetoothCapabilities;
}
