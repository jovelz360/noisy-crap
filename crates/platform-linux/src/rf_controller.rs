use async_trait::async_trait;
use noisy_crap_core::{PlatformError, PlatformResult, RfController};
use noisy_crap_ipc::{
    RfCapabilities, TxPowerGranularity, TxPowerState, TxPowerTarget, WifiBandPreference,
    WifiMetrics,
};

fn unsupported() -> PlatformError {
    PlatformError::UnsupportedCapability("Linux backend scheduled for Release 2".to_string())
}

/// Linux Release 2 RF Controller stub (`nl80211` granular dBm TX power & band lock).
#[derive(Debug, Default)]
pub struct LinuxRfController;

#[async_trait]
impl RfController for LinuxRfController {
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
        Err(unsupported())
    }

    async fn set_band_preference(&self, _pref: WifiBandPreference) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn set_tx_power(&self, _target: TxPowerTarget) -> PlatformResult<TxPowerState> {
        Err(unsupported())
    }

    async fn set_probe_suppression(&self, _enabled: bool) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn set_mac_randomization(&self, _enabled: bool) -> PlatformResult<()> {
        Err(unsupported())
    }

    fn capabilities(&self) -> RfCapabilities {
        RfCapabilities {
            tx_power_granularity: TxPowerGranularity::ExactDbm,
            min_dbm: Some(1),
            max_dbm: Some(20),
            band_locking_supported: true,
            probe_suppression_supported: true,
            mac_randomization_supported: true,
            backend_name: "linux-nl80211-stub".to_string(),
        }
    }
}
