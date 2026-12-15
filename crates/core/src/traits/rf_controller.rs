use async_trait::async_trait;
use noisy_crap_ipc::{
    RfCapabilities, TxPowerState, TxPowerTarget, WifiBandPreference, WifiMetrics,
};

use crate::error::PlatformResult;

/// Pillar 2 (Wi-Fi): Dynamic RSSI-guided TX power bubble, band lock, probe & MAC hardening.
#[async_trait]
pub trait RfController: Send + Sync {
    /// Poll current AP SSID/BSSID, RSSI (dBm), link quality, packet loss, band, and cipher.
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics>;

    /// Lock or prefer 2.4 GHz Only, 5 GHz Only, or Dual Band.
    async fn set_band_preference(&self, pref: WifiBandPreference) -> PlatformResult<()>;

    /// Adjust TX power: coarse driver steps on Windows or exact dBm via nl80211 on Linux.
    async fn set_tx_power(&self, target: TxPowerTarget) -> PlatformResult<TxPowerState>;

    /// Suppress background SSID probe requests while associated.
    async fn set_probe_suppression(&self, enabled: bool) -> PlatformResult<()>;

    /// Enable/disable per-session MAC address & IE randomization.
    async fn set_mac_randomization(&self, enabled: bool) -> PlatformResult<()>;

    /// Configure RTS/CTS threshold in bytes to prevent hidden-node collisions while TX power is trimmed (`None` disables/restores default).
    async fn set_rts_threshold(&self, _threshold_bytes: Option<u32>) -> PlatformResult<()> {
        Ok(())
    }

    fn capabilities(&self) -> RfCapabilities;
}
