use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{PlatformError, PlatformResult, RfController};
use noisy_crap_ipc::{
    PowerStep, RfCapabilities, TxPowerGranularity, TxPowerState, TxPowerTarget, WifiBandPreference,
    WifiMetrics,
};
use tracing::debug;

#[derive(Debug)]
struct State {
    metrics: WifiMetrics,
}

impl Default for State {
    fn default() -> Self {
        Self {
            metrics: WifiMetrics {
                interface_name: "Wi-Fi (stub)".to_string(),
                ..WifiMetrics::default()
            },
        }
    }
}

/// Windows Release 1 RF Controller stub (`wlanapi.dll` & WMI/Registry added in Stage 1.4).
#[derive(Debug, Default)]
pub struct WinRfController {
    state: Mutex<State>,
}

fn step_percent(step: PowerStep) -> u8 {
    match step {
        PowerStep::Lowest => 15,
        PowerStep::MediumLow => 35,
        PowerStep::Medium => 55,
        PowerStep::MediumHigh => 75,
        PowerStep::Highest => 100,
    }
}

#[async_trait]
impl RfController for WinRfController {
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
        let guard = self.state.lock().unwrap();
        Ok(guard.metrics.clone())
    }

    async fn set_band_preference(&self, pref: WifiBandPreference) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(?pref, "WinRfController::set_band_preference (stub)");
        guard.metrics.band_preference = pref;
        Ok(())
    }

    async fn set_tx_power(&self, target: TxPowerTarget) -> PlatformResult<TxPowerState> {
        let step = match target {
            TxPowerTarget::Step(step) => step,
            TxPowerTarget::ExactDbm(_) => {
                return Err(PlatformError::UnsupportedCapability(
                    "Windows drivers support coarse PowerStep only; exact dBm is Release 2 Linux"
                        .to_string(),
                ));
            }
        };
        let next = TxPowerState {
            step,
            exact_dbm: None,
            percent_estimate: step_percent(step),
        };
        let mut guard = self.state.lock().unwrap();
        debug!(?next, "WinRfController::set_tx_power (stub)");
        guard.metrics.tx_power = next.clone();
        Ok(next)
    }

    async fn set_probe_suppression(&self, enabled: bool) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(enabled, "WinRfController::set_probe_suppression (stub)");
        guard.metrics.probe_suppression_active = enabled;
        Ok(())
    }

    async fn set_mac_randomization(&self, enabled: bool) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(enabled, "WinRfController::set_mac_randomization (stub)");
        guard.metrics.mac_randomization_active = enabled;
        Ok(())
    }

    fn capabilities(&self) -> RfCapabilities {
        RfCapabilities {
            tx_power_granularity: TxPowerGranularity::CoarseSteps,
            min_dbm: None,
            max_dbm: None,
            band_locking_supported: true,
            probe_suppression_supported: true,
            mac_randomization_supported: true,
            backend_name: "windows-wlanapi-stub".to_string(),
        }
    }
}
