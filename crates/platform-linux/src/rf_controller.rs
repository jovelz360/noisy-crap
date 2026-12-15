use std::sync::{Arc, Mutex};

use async_trait::async_trait;
#[cfg(target_os = "linux")]
use noisy_crap_core::PlatformError;
use noisy_crap_core::{PlatformResult, RfController};
use noisy_crap_ipc::{
    RfCapabilities, TxPowerGranularity, TxPowerState, TxPowerTarget, WifiBandPreference,
    WifiMetrics,
};
use tracing::{debug, info};

use crate::nl80211::{
    compute_packet_loss_percent, dbm_to_power_step, power_step_to_dbm,
};

#[derive(Debug, Default)]
struct PrevCounters {
    tx: u32,
    failed: u32,
    retries: u32,
    initialized: bool,
}

#[derive(Debug)]
struct State {
    metrics: WifiMetrics,
    prev_counters: PrevCounters,
    hardware_mutations_enabled: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            metrics: WifiMetrics {
                interface_name: "wlan0".to_string(),
                tx_power: TxPowerState {
                    step: noisy_crap_ipc::PowerStep::Highest,
                    exact_dbm: Some(20),
                    percent_estimate: 100,
                },
                ..WifiMetrics::default()
            },
            prev_counters: PrevCounters::default(),
            hardware_mutations_enabled: true,
        }
    }
}

/// Linux Release 2 RF Controller using direct `nl80211` Generic Netlink sockets for
/// exact dBm TX power control, strict band locking, scheduled scan suppression, and MAC randomization.
pub struct LinuxRfController {
    state: Arc<Mutex<State>>,
}

impl LinuxRfController {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    /// Construct a controller safe for automated tests (skips kernel Netlink / wpa_cli mutations).
    pub fn new_test_safe() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                hardware_mutations_enabled: false,
                ..State::default()
            })),
        }
    }
}

impl Default for LinuxRfController {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl RfController for LinuxRfController {
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
        #[cfg(target_os = "linux")]
        let live = tokio::task::spawn_blocking(crate::nl80211::live::query_live_linux_wlan_snapshot)
            .await
            .map_err(|e| PlatformError::Internal(format!("nl80211 poll join error: {e}")))?;
        #[cfg(not(target_os = "linux"))]
        let live: Option<crate::nl80211::LiveLinuxWlanSnapshot> = None;

        let mut guard = self.state.lock().unwrap();
        if let Some(snap) = live {
            guard.metrics.interface_name = snap.interface_name;
            guard.metrics.connected = snap.connected;
            guard.metrics.ssid = snap.ssid;
            guard.metrics.bssid = snap.bssid;
            guard.metrics.rssi_dbm = snap.rssi_dbm;
            guard.metrics.link_quality_percent = snap.link_quality_percent;
            guard.metrics.active_band = snap.active_band;
            guard.metrics.encryption = snap.encryption;
            if let (Some(tx), Some(fail)) = (snap.tx_packets, snap.tx_failed) {
                if guard.prev_counters.initialized && tx >= guard.prev_counters.tx {
                    guard.metrics.packet_loss_percent = compute_packet_loss_percent(
                        guard.prev_counters.tx,
                        guard.prev_counters.failed,
                        tx,
                        fail,
                    );
                    if let Some(retries) = snap.tx_retries {
                        guard.metrics.tx_retry_percent = compute_packet_loss_percent(
                            guard.prev_counters.tx,
                            guard.prev_counters.retries,
                            tx,
                            retries,
                        );
                    }
                }
                guard.prev_counters = PrevCounters {
                    tx,
                    failed: fail,
                    retries: snap.tx_retries.unwrap_or(guard.prev_counters.retries),
                    initialized: true,
                };
            }
            if snap.tx_bitrate_mbps.is_some() {
                guard.metrics.tx_bitrate_mbps = snap.tx_bitrate_mbps;
            } else if !snap.connected {
                guard.metrics.tx_bitrate_mbps = None;
            }
        }
        Ok(guard.metrics.clone())
    }

    async fn set_band_preference(&self, pref: WifiBandPreference) -> PlatformResult<()> {
        let hardware_mutations = {
            let guard = self.state.lock().unwrap();
            debug!(?pref, "LinuxRfController::set_band_preference");
            guard.hardware_mutations_enabled
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                crate::nl80211::live::apply_linux_band_preference(pref)
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("band lock join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        self.state.lock().unwrap().metrics.band_preference = pref;
        Ok(())
    }

    async fn set_tx_power(&self, target: TxPowerTarget) -> PlatformResult<TxPowerState> {
        let dbm = match target {
            TxPowerTarget::ExactDbm(dbm) => dbm.clamp(1, 20),
            TxPowerTarget::Step(step) => power_step_to_dbm(step),
        };
        let (step, percent_estimate) = dbm_to_power_step(dbm);
        let next = TxPowerState {
            step,
            exact_dbm: Some(dbm),
            percent_estimate,
        };

        let hardware_mutations = {
            let guard = self.state.lock().unwrap();
            debug!(dbm, ?step, "LinuxRfController::set_tx_power");
            guard.hardware_mutations_enabled
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || crate::nl80211::live::apply_nl80211_tx_power_dbm(dbm))
                .await
                .map_err(|e| PlatformError::Internal(format!("nl80211 TX power join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        self.state.lock().unwrap().metrics.tx_power = next.clone();
        Ok(next)
    }

    async fn set_probe_suppression(&self, enabled: bool) -> PlatformResult<()> {
        let hardware_mutations = {
            let guard = self.state.lock().unwrap();
            debug!(enabled, "LinuxRfController::set_probe_suppression");
            guard.hardware_mutations_enabled
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                crate::nl80211::live::apply_nl80211_probe_suppression(enabled)
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("probe suppress join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        self.state.lock().unwrap().metrics.probe_suppression_active = enabled;
        info!(enabled, "updated Linux Wi-Fi probe suppression");
        Ok(())
    }

    async fn set_mac_randomization(&self, enabled: bool) -> PlatformResult<()> {
        let hardware_mutations = {
            let guard = self.state.lock().unwrap();
            debug!(enabled, "LinuxRfController::set_mac_randomization");
            guard.hardware_mutations_enabled
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                crate::nl80211::live::apply_linux_mac_randomization(enabled)
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("MAC rand join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        self.state.lock().unwrap().metrics.mac_randomization_active = enabled;
        Ok(())
    }

    async fn set_rts_threshold(&self, threshold_bytes: Option<u32>) -> PlatformResult<()> {
        let hardware_mutations = {
            let guard = self.state.lock().unwrap();
            debug!(?threshold_bytes, "LinuxRfController::set_rts_threshold");
            guard.hardware_mutations_enabled
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                crate::nl80211::live::apply_nl80211_rts_threshold(threshold_bytes)
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("nl80211 RTS join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        self.state.lock().unwrap().metrics.rts_cts_active = threshold_bytes.is_some();
        Ok(())
    }

    fn capabilities(&self) -> RfCapabilities {
        RfCapabilities {
            tx_power_granularity: TxPowerGranularity::ExactDbm,
            min_dbm: Some(1),
            max_dbm: Some(20),
            band_locking_supported: true,
            probe_suppression_supported: true,
            mac_randomization_supported: true,
            backend_name: "linux-nl80211".to_string(),
        }
    }
}
