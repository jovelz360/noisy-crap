use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use noisy_crap_core::{PlatformBackend, PlatformError};
use noisy_crap_ipc::{
    ActiveWindowInfo, AlertSeverity, AppConfig, BluetoothConfig, BluetoothRadioState,
    DaemonStateSnapshot, EmShieldConfig, IpcEvent, OverlayTarget, OverlayTargetMode,
    PlatformCapabilities, PowerStep, SecurityLevel, SecurityMode, SensitiveAppRule,
    TelemetrySnapshot, TrafficMorphConfig, TransitionReason, TxPowerTarget, WifiConfig,
    WifiEncryption, WifiMetrics,
};
use tokio::sync::{broadcast, Mutex, RwLock};
use tracing::{debug, info, warn};

use crate::config_store::ConfigStore;

/// Check whether `window` matches an enabled sensitive-application rule.
pub fn matches_sensitive_rule(window: &ActiveWindowInfo, rule: &SensitiveAppRule) -> bool {
    if !rule.enabled {
        return false;
    }

    let proc_pattern = rule
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let title_pattern = rule
        .title_contains
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if proc_pattern.is_none() && title_pattern.is_none() {
        return false;
    }

    if let Some(expected_proc) = proc_pattern {
        let actual_norm = normalize_proc_name(&window.process_name);
        let expected_norm = normalize_proc_name(expected_proc);
        if actual_norm != expected_norm {
            return false;
        }
    }

    if let Some(needle) = title_pattern {
        let title_lower = window.window_title.to_ascii_lowercase();
        let needle_lower = needle.to_ascii_lowercase();
        if !title_lower.contains(&needle_lower) {
            return false;
        }
    }

    true
}

fn normalize_proc_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Pure FSM evaluation for Level 0 / Level 1 / Level 2 transitions.
pub fn evaluate_desired_state(
    config: &AppConfig,
    wifi: &WifiMetrics,
    focused: Option<&ActiveWindowInfo>,
    previous_level: SecurityLevel,
) -> (SecurityLevel, TransitionReason) {
    if let SecurityMode::ManualOverride(level) = config.security_mode {
        return (level, TransitionReason::ManualLock);
    }

    if let Some(win) = focused {
        if config
            .sensitive_apps
            .iter()
            .any(|rule| matches_sensitive_rule(win, rule))
        {
            return (
                SecurityLevel::Level2PhantomMode,
                TransitionReason::SensitiveAppFocused {
                    process_name: win.process_name.clone(),
                    window_title: win.window_title.clone(),
                },
            );
        }
    }

    if wifi.connected {
        let is_trusted = wifi.ssid.as_deref().is_some_and(|ssid| {
            config
                .wifi
                .trusted_ssids
                .iter()
                .any(|trusted| trusted.trim().eq_ignore_ascii_case(ssid.trim()))
        });
        if is_trusted {
            return (
                SecurityLevel::Level0Dormant,
                TransitionReason::TrustedNetwork {
                    ssid: wifi.ssid.clone().unwrap_or_default(),
                },
            );
        }
        return (
            SecurityLevel::Level1PublicShield,
            TransitionReason::UntrustedNetwork {
                ssid: wifi.ssid.clone(),
            },
        );
    }

    let reason = if previous_level == SecurityLevel::Level2PhantomMode {
        TransitionReason::SensitiveAppUnfocused
    } else {
        TransitionReason::StartupDefault
    };
    (SecurityLevel::Level0Dormant, reason)
}

/// Conservative minimum TX power floor (dBm) to avoid hidden-node deafness and 1/2-FEC MCS collapse.
pub const SAFE_MIN_TX_DBM: i32 = 8;
/// Maximum acceptable MAC-layer TX retry percentage before stepping TX power back up.
pub const MAX_TX_RETRY_PERCENT: f32 = 5.0;
/// Maximum allowed relative drop from baseline uplink PHY bitrate before reverting TX trim.
pub const MIN_MCS_BITRATE_RATIO: f32 = 0.75;
/// Minimum PHY bitrate (Mbps) required before trimming TX power (blocks BPSK/QPSK 1/2-FEC downshift).
pub const MIN_SAFE_PHY_MBPS: f32 = 54.0;
/// RTS/CTS frame threshold (bytes) armed while dynamic TX power trimming is active.
pub const RTS_CTS_PROTECTED_THRESHOLD: u32 = 256;

/// Link health telemetry evaluated before reducing client uplink TX power.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TxLinkHealth {
    pub rssi_dbm: i32,
    pub packet_loss_percent: f32,
    pub tx_retry_percent: f32,
    pub tx_bitrate_mbps: Option<f32>,
    pub baseline_tx_bitrate_mbps: Option<f32>,
}

/// Detect whether Wi-Fi rate control downshifted to an overly low/long-range MCS rate.
pub fn mcs_downshift_detected(
    tx_bitrate_mbps: Option<f32>,
    baseline_tx_bitrate_mbps: Option<f32>,
) -> bool {
    let Some(rate) = tx_bitrate_mbps else {
        return false;
    };
    if !rate.is_finite() || rate < MIN_SAFE_PHY_MBPS {
        return true;
    }
    if let Some(base) = baseline_tx_bitrate_mbps {
        if base.is_finite() && base > 0.0 && rate < base * MIN_MCS_BITRATE_RATIO {
            return true;
        }
    }
    false
}

fn tx_link_requires_full_power(health: &TxLinkHealth, rssi_floor_dbm: i32) -> bool {
    !health.packet_loss_percent.is_finite()
        || health.packet_loss_percent > 2.0
        || !health.tx_retry_percent.is_finite()
        || health.tx_retry_percent > MAX_TX_RETRY_PERCENT
        || health.rssi_dbm < rssi_floor_dbm
        || mcs_downshift_detected(health.tx_bitrate_mbps, health.baseline_tx_bitrate_mbps)
}

/// MCS-locked, retry-guarded TX power step selector for Windows coarse driver levels.
pub fn select_tx_power_step_guarded(health: TxLinkHealth, rssi_floor_dbm: i32) -> PowerStep {
    if tx_link_requires_full_power(&health, rssi_floor_dbm) {
        return PowerStep::Highest;
    }
    let headroom = health.rssi_dbm - rssi_floor_dbm;
    if headroom >= 24 {
        PowerStep::Lowest
    } else if headroom >= 16 {
        PowerStep::MediumLow
    } else if headroom >= 8 {
        PowerStep::Medium
    } else if headroom >= 4 {
        PowerStep::MediumHigh
    } else {
        PowerStep::Highest
    }
}

/// MCS-locked, retry-guarded exact dBm selector for Linux `nl80211` continuous TX power control.
pub fn select_tx_power_dbm_guarded(
    health: TxLinkHealth,
    rssi_floor_dbm: i32,
    min_dbm: i32,
    max_dbm: i32,
) -> i32 {
    let hi = min_dbm.max(max_dbm);
    let lo = min_dbm.max(SAFE_MIN_TX_DBM).min(hi);
    if tx_link_requires_full_power(&health, rssi_floor_dbm) {
        return hi;
    }
    let headroom = health.rssi_dbm - rssi_floor_dbm;
    let target = if headroom >= 28 {
        lo
    } else if headroom >= 20 {
        lo + (hi - lo) / 4
    } else if headroom >= 12 {
        lo + (hi - lo) / 2
    } else if headroom >= 4 {
        lo + ((hi - lo) * 3) / 4
    } else {
        hi
    };
    target.clamp(lo, hi)
}

/// Pure RSSI-guided TX power step selector for Windows coarse driver levels.
pub fn select_tx_power_step(
    rssi_dbm: i32,
    packet_loss_percent: f32,
    rssi_floor_dbm: i32,
) -> PowerStep {
    select_tx_power_step_guarded(
        TxLinkHealth {
            rssi_dbm,
            packet_loss_percent,
            tx_retry_percent: 0.0,
            tx_bitrate_mbps: None,
            baseline_tx_bitrate_mbps: None,
        },
        rssi_floor_dbm,
    )
}

/// Pure RSSI-guided exact dBm selector for Linux `nl80211` continuous TX power control.
pub fn select_tx_power_dbm(
    rssi_dbm: i32,
    packet_loss_percent: f32,
    rssi_floor_dbm: i32,
    min_dbm: i32,
    max_dbm: i32,
) -> i32 {
    select_tx_power_dbm_guarded(
        TxLinkHealth {
            rssi_dbm,
            packet_loss_percent,
            tx_retry_percent: 0.0,
            tx_bitrate_mbps: None,
            baseline_tx_bitrate_mbps: None,
        },
        rssi_floor_dbm,
        min_dbm,
        max_dbm,
    )
}

/// Evaluate active Wi-Fi encryption policy and emit an alert descriptor for weak links.
pub fn check_encryption_alert(
    wifi: &WifiMetrics,
) -> Option<(AlertSeverity, &'static str, String)> {
    if !wifi.connected {
        return None;
    }
    let ssid_label = wifi.ssid.as_deref().unwrap_or("<hidden SSID>");
    match wifi.encryption {
        WifiEncryption::Open => Some((
            AlertSeverity::Critical,
            "WIFI_OPEN_NETWORK",
            format!("Connected to unencrypted network '{ssid_label}'. Traffic is exposed over the air."),
        )),
        WifiEncryption::Wep => Some((
            AlertSeverity::Critical,
            "WIFI_WEP_DEPRECATED",
            format!("Network '{ssid_label}' uses broken WEP encryption."),
        )),
        WifiEncryption::WpaTkip => Some((
            AlertSeverity::Warning,
            "WIFI_WPA_TKIP_WEAK",
            format!("Network '{ssid_label}' uses legacy WPA-TKIP; prefer WPA2-AES or WPA3."),
        )),
        WifiEncryption::Wpa3 | WifiEncryption::Wpa2Aes | WifiEncryption::Unknown => None,
    }
}

#[derive(Debug, Clone)]
struct PolicyRuntimeState {
    active_level: SecurityLevel,
    last_reason: TransitionReason,
    last_alert_key: Option<(Option<String>, &'static str)>,
    last_overlay_target: Option<OverlayTarget>,
    em_armed: bool,
    traffic_armed: bool,
    last_link_id: Option<(Option<String>, Option<String>)>,
    baseline_tx_bitrate_mbps: Option<f32>,
    rts_cts_armed: bool,
    tx_power_trimmed: bool,
    last_wifi: Option<WifiMetrics>,
    wifi_poll_failures: u8,
    last_focused: Option<ActiveWindowInfo>,
}

impl PolicyRuntimeState {
    fn from_config(config: &AppConfig) -> Self {
        let active_level = match config.security_mode {
            SecurityMode::ManualOverride(level) => level,
            SecurityMode::AutoContext => SecurityLevel::Level0Dormant,
        };
        Self {
            active_level,
            last_reason: TransitionReason::StartupDefault,
            last_alert_key: None,
            last_overlay_target: None,
            em_armed: false,
            traffic_armed: false,
            last_link_id: None,
            baseline_tx_bitrate_mbps: None,
            rts_cts_armed: false,
            tx_power_trimmed: false,
            last_wifi: None,
            wifi_poll_failures: 0,
            last_focused: None,
        }
    }
}

/// Shared runtime controller driving the Context-Aware Policy Engine and OS backends.
pub struct DaemonController {
    config: RwLock<AppConfig>,
    runtime: RwLock<PolicyRuntimeState>,
    reconcile_lock: Mutex<()>,
    backend: PlatformBackend,
    capabilities: PlatformCapabilities,
    store: ConfigStore,
    events_tx: broadcast::Sender<IpcEvent>,
    process_sampler: std::sync::Mutex<ProcessSampler>,
}

impl DaemonController {
    pub fn new(backend: PlatformBackend, store: ConfigStore) -> Arc<Self> {
        let config = store.load_or_default();
        let runtime = PolicyRuntimeState::from_config(&config);
        let capabilities = backend.capabilities();
        let (events_tx, _) = broadcast::channel(128);
        Arc::new(Self {
            config: RwLock::new(config),
            runtime: RwLock::new(runtime),
            reconcile_lock: Mutex::new(()),
            backend,
            capabilities,
            store,
            events_tx,
            process_sampler: std::sync::Mutex::new(ProcessSampler::new()),
        })
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.events_tx.subscribe()
    }

    pub fn capabilities(&self) -> &PlatformCapabilities {
        &self.capabilities
    }

    pub async fn config(&self) -> AppConfig {
        self.config.read().await.clone()
    }

    /// Push initial subsystem policies on daemon startup and compute initial state.
    pub async fn initialize(&self) {
        let cfg = self.config().await;
        self.apply_static_subsystem_configs(&cfg).await;
        self.reconcile().await;
    }

    /// Disarm active Level 2 components and restore TX/RTS defaults cleanly during graceful shutdown.
    pub async fn shutdown(&self) {
        let _guard = self.reconcile_lock.lock().await;
        if let Err(err) = self.backend.em_shield.set_active(false).await {
            warn!(error = %err, "failed to disarm EM shield on shutdown");
        }
        if let Err(err) = self.backend.traffic_morpher.stop().await {
            warn!(error = %err, "failed to stop traffic morpher on shutdown");
        }
        let (was_rts, was_tx) = {
            let rt = self.runtime.read().await;
            (rt.rts_cts_armed, rt.tx_power_trimmed)
        };
        if was_rts {
            if let Err(err) = self.backend.rf_controller.set_rts_threshold(None).await {
                debug!(error = %err, "failed to restore RTS threshold on shutdown");
            }
            self.runtime.write().await.rts_cts_armed = false;
        }
        if was_tx {
            let restore_target = match self.capabilities.rf.tx_power_granularity {
                noisy_crap_ipc::TxPowerGranularity::ExactDbm => {
                    Some(TxPowerTarget::ExactDbm(self.capabilities.rf.max_dbm.unwrap_or(20)))
                }
                noisy_crap_ipc::TxPowerGranularity::CoarseSteps => {
                    Some(TxPowerTarget::Step(PowerStep::Highest))
                }
                noisy_crap_ipc::TxPowerGranularity::Unsupported => None,
            };
            if let Some(target) = restore_target {
                if let Err(err) = self.backend.rf_controller.set_tx_power(target).await {
                    debug!(error = %err, "failed to restore TX power on shutdown");
                }
            }
            self.runtime.write().await.tx_power_trimmed = false;
        }
    }

    async fn apply_static_subsystem_configs(&self, cfg: &AppConfig) {
        if let Err(err) = self.backend.em_shield.apply_config(cfg.em_shield.clone()).await {
            warn!(error = %err, "em_shield.apply_config failed");
        }
        if let Err(err) = self
            .backend
            .rf_controller
            .set_band_preference(cfg.wifi.band_preference)
            .await
        {
            warn!(error = %err, "rf_controller.set_band_preference failed");
        }
        if let Err(err) = self
            .backend
            .rf_controller
            .set_probe_suppression(cfg.wifi.probe_suppression)
            .await
        {
            warn!(error = %err, "rf_controller.set_probe_suppression failed");
        }
        if let Err(err) = self
            .backend
            .bluetooth_guard
            .apply_policy(cfg.bluetooth.clone())
            .await
        {
            warn!(error = %err, "bluetooth_guard.apply_policy failed");
        }
        if let Err(err) = self
            .backend
            .traffic_morpher
            .apply_config(cfg.traffic_morph.clone())
            .await
        {
            warn!(error = %err, "traffic_morpher.apply_config failed");
        }
    }

    /// Re-evaluate security posture from live Wi-Fi metrics and focused window state.
    pub async fn reconcile(&self) {
        let _guard = self.reconcile_lock.lock().await;
        self.reconcile_locked().await;
    }

    async fn reconcile_locked(&self) {
        let cfg = self.config.read().await.clone();

        let wifi = match self.backend.rf_controller.poll_metrics().await {
            Ok(m) => {
                let mut rt = self.runtime.write().await;
                rt.wifi_poll_failures = 0;
                rt.last_wifi = Some(m.clone());
                m
            }
            Err(err) => {
                debug!(error = %err, "rf_controller.poll_metrics failed");
                let mut rt = self.runtime.write().await;
                rt.wifi_poll_failures = rt.wifi_poll_failures.saturating_add(1);
                if rt.wifi_poll_failures <= 2 {
                    rt.last_wifi.clone().unwrap_or_default()
                } else {
                    rt.last_wifi = None;
                    WifiMetrics::default()
                }
            }
        };

        let focused = match self.backend.window_watcher.active_window().await {
            Ok(w) => {
                self.runtime.write().await.last_focused = w.clone();
                w
            }
            Err(err) => {
                debug!(error = %err, "window_watcher.active_window failed");
                self.runtime.read().await.last_focused.clone()
            }
        };

        let previous_level = self.runtime.read().await.active_level;
        let (next_level, reason) =
            evaluate_desired_state(&cfg, &wifi, focused.as_ref(), previous_level);

        // Enforce Level 0 baseline (probe suppression + Bluetooth cloak)
        if let Err(err) = self
            .backend
            .rf_controller
            .set_probe_suppression(cfg.wifi.probe_suppression)
            .await
        {
            debug!(error = %err, "set_probe_suppression failed during reconcile");
        }

        // Enforce Level 1 RF footprint controls
        let level1_or_higher = next_level >= SecurityLevel::Level1PublicShield;
        let mac_rand = level1_or_higher && cfg.wifi.mac_randomization;
        if let Err(err) = self
            .backend
            .rf_controller
            .set_mac_randomization(mac_rand)
            .await
        {
            debug!(error = %err, "set_mac_randomization failed");
        }

        let link_id = if wifi.connected {
            Some((wifi.ssid.clone(), wifi.bssid.clone()))
        } else {
            None
        };
        let baseline_tx_bitrate_mbps = {
            let mut rt = self.runtime.write().await;
            if rt.last_link_id != link_id {
                rt.last_link_id = link_id;
                rt.baseline_tx_bitrate_mbps = None;
            }
            if wifi.connected {
                let at_full_tx = wifi.tx_power.step == PowerStep::Highest
                    && wifi.tx_power.exact_dbm.is_none_or(|dbm| {
                        dbm >= self.capabilities.rf.max_dbm.unwrap_or(20)
                    });
                if let Some(rate) = wifi.tx_bitrate_mbps.filter(|&r| r.is_finite() && r > 0.0) {
                    if rt.baseline_tx_bitrate_mbps.is_none() || at_full_tx {
                        rt.baseline_tx_bitrate_mbps = Some(
                            rt.baseline_tx_bitrate_mbps
                                .map_or(rate, |prev| prev * 0.8 + rate * 0.2),
                        );
                    }
                }
            }
            rt.baseline_tx_bitrate_mbps
        };

        let mut tx_trimmed = false;
        let was_tx_trimmed = self.runtime.read().await.tx_power_trimmed;
        if cfg.wifi.dynamic_tx_power {
            match self.capabilities.rf.tx_power_granularity {
                noisy_crap_ipc::TxPowerGranularity::ExactDbm => {
                    let min_dbm = self.capabilities.rf.min_dbm.unwrap_or(SAFE_MIN_TX_DBM);
                    let max_dbm = self.capabilities.rf.max_dbm.unwrap_or(20);
                    let target_dbm = if level1_or_higher {
                        match wifi.rssi_dbm {
                            Some(rssi) => select_tx_power_dbm_guarded(
                                TxLinkHealth {
                                    rssi_dbm: rssi,
                                    packet_loss_percent: wifi.packet_loss_percent,
                                    tx_retry_percent: wifi.tx_retry_percent,
                                    tx_bitrate_mbps: wifi.tx_bitrate_mbps,
                                    baseline_tx_bitrate_mbps,
                                },
                                cfg.wifi.rssi_floor_dbm,
                                min_dbm,
                                max_dbm,
                            ),
                            None => max_dbm,
                        }
                    } else {
                        max_dbm
                    };
                    tx_trimmed = target_dbm < max_dbm;
                    if wifi.tx_power.exact_dbm != Some(target_dbm) {
                        if let Err(err) = self
                            .backend
                            .rf_controller
                            .set_tx_power(TxPowerTarget::ExactDbm(target_dbm))
                            .await
                        {
                            debug!(error = %err, "set_tx_power(ExactDbm) failed");
                        }
                    }
                }
                noisy_crap_ipc::TxPowerGranularity::CoarseSteps => {
                    let target_step = if level1_or_higher {
                        match wifi.rssi_dbm {
                            Some(rssi) => select_tx_power_step_guarded(
                                TxLinkHealth {
                                    rssi_dbm: rssi,
                                    packet_loss_percent: wifi.packet_loss_percent,
                                    tx_retry_percent: wifi.tx_retry_percent,
                                    tx_bitrate_mbps: wifi.tx_bitrate_mbps,
                                    baseline_tx_bitrate_mbps,
                                },
                                cfg.wifi.rssi_floor_dbm,
                            ),
                            None => PowerStep::Highest,
                        }
                    } else {
                        PowerStep::Highest
                    };
                    tx_trimmed = target_step != PowerStep::Highest;
                    if wifi.tx_power.step != target_step {
                        if let Err(err) = self
                            .backend
                            .rf_controller
                            .set_tx_power(TxPowerTarget::Step(target_step))
                            .await
                        {
                            debug!(error = %err, "set_tx_power(Step) failed");
                        }
                    }
                }
                noisy_crap_ipc::TxPowerGranularity::Unsupported => {}
            }
        } else if was_tx_trimmed
            || wifi.tx_power.step != PowerStep::Highest
            || wifi
                .tx_power
                .exact_dbm
                .is_some_and(|d| d < self.capabilities.rf.max_dbm.unwrap_or(20))
        {
            match self.capabilities.rf.tx_power_granularity {
                noisy_crap_ipc::TxPowerGranularity::ExactDbm => {
                    let max_dbm = self.capabilities.rf.max_dbm.unwrap_or(20);
                    let _ = self
                        .backend
                        .rf_controller
                        .set_tx_power(TxPowerTarget::ExactDbm(max_dbm))
                        .await;
                }
                noisy_crap_ipc::TxPowerGranularity::CoarseSteps => {
                    let _ = self
                        .backend
                        .rf_controller
                        .set_tx_power(TxPowerTarget::Step(PowerStep::Highest))
                        .await;
                }
                noisy_crap_ipc::TxPowerGranularity::Unsupported => {}
            }
        }
        self.runtime.write().await.tx_power_trimmed = tx_trimmed;

        let rts_was_armed = self.runtime.read().await.rts_cts_armed;
        if rts_was_armed != tx_trimmed {
            let threshold = if tx_trimmed {
                Some(RTS_CTS_PROTECTED_THRESHOLD)
            } else {
                None
            };
            if let Err(err) = self.backend.rf_controller.set_rts_threshold(threshold).await {
                debug!(error = %err, ?threshold, "set_rts_threshold failed");
            } else {
                self.runtime.write().await.rts_cts_armed = tx_trimmed;
            }
        }

        // Enforce Level 2 EM Shielding & Traffic Morphing
        let level2_active = next_level == SecurityLevel::Level2PhantomMode;
        if level2_active {
            let target = match (cfg.em_shield.target_mode, focused.as_ref()) {
                (OverlayTargetMode::ActiveSensitiveWindow, Some(win)) => OverlayTarget::Window {
                    native_handle: win.native_handle,
                    rect: win.rect,
                },
                _ => OverlayTarget::FullDisplay,
            };
            let need_target_update = self.runtime.read().await.last_overlay_target != Some(target);
            if need_target_update {
                if let Err(err) = self.backend.em_shield.set_target(target).await {
                    debug!(error = %err, "em_shield.set_target failed");
                } else {
                    self.runtime.write().await.last_overlay_target = Some(target);
                }
            }
        }

        let em_was_armed = self.runtime.read().await.em_armed;
        if em_was_armed != level2_active {
            if let Err(err) = self.backend.em_shield.set_active(level2_active).await {
                warn!(error = %err, level2_active, "em_shield.set_active failed");
            } else {
                self.runtime.write().await.em_armed = level2_active;
            }
        }

        let should_run_traffic = level2_active && cfg.traffic_morph.enabled;
        let traffic_was_armed = self.runtime.read().await.traffic_armed;
        if traffic_was_armed != should_run_traffic {
            let res = if should_run_traffic {
                self.backend.traffic_morpher.start().await
            } else {
                self.backend.traffic_morpher.stop().await
            };
            if let Err(err) = res {
                warn!(error = %err, should_run_traffic, "traffic_morpher toggle failed");
            } else {
                self.runtime.write().await.traffic_armed = should_run_traffic;
            }
        }

        // Enforce Bluetooth idle auto-sleep when adapter is idle with zero connections
        if cfg.bluetooth.auto_sleep_idle {
            if let Ok(bt_status) = self.backend.bluetooth_guard.status().await {
                if bt_status.active_connections == 0
                    && bt_status.pairing_window_remaining_secs.is_none()
                    && bt_status.radio_state != BluetoothRadioState::OffOrAsleep
                    && bt_status.radio_state != BluetoothRadioState::Unavailable
                    && bt_status.idle_seconds >= cfg.bluetooth.idle_timeout_secs
                {
                    if let Err(err) = self.backend.bluetooth_guard.set_radio_sleep(true).await {
                        debug!(error = %err, "bluetooth idle auto-sleep failed");
                    }
                }
            }
        }

        // Check encryption alerts (emit only on new alert condition)
        let next_alert = check_encryption_alert(&wifi);
        let next_alert_key = next_alert
            .as_ref()
            .map(|(_, code, _)| (wifi.ssid.clone(), *code));
        {
            let mut rt = self.runtime.write().await;
            if next_alert_key != rt.last_alert_key {
                rt.last_alert_key = next_alert_key;
                if let Some((severity, code, message)) = next_alert {
                    let _ = self.events_tx.send(IpcEvent::SecurityAlert {
                        severity,
                        code: code.to_string(),
                        message,
                    });
                }
            }

            let level_changed = rt.active_level != next_level;
            rt.active_level = next_level;
            rt.last_reason = reason.clone();
            if level_changed {
                info!(?previous_level, ?next_level, ?reason, "security level transitioned");
                let _ = self.events_tx.send(IpcEvent::SecurityStateChanged {
                    previous: previous_level,
                    current: next_level,
                    reason,
                });
            }
        }
    }

    pub async fn telemetry(&self) -> TelemetrySnapshot {
        let cfg = self.config.read().await.clone();
        let (active_level, last_transition_reason) = {
            let rt = self.runtime.read().await;
            (rt.active_level, rt.last_reason.clone())
        };

        let wifi = self
            .backend
            .rf_controller
            .poll_metrics()
            .await
            .unwrap_or_default();
        let em_shield = self
            .backend
            .em_shield
            .status()
            .await
            .unwrap_or_default();
        let traffic_morph = self
            .backend
            .traffic_morpher
            .status()
            .await
            .unwrap_or_default();
        let bluetooth = self
            .backend
            .bluetooth_guard
            .status()
            .await
            .unwrap_or_default();
        let focused_window = self
            .backend
            .window_watcher
            .active_window()
            .await
            .unwrap_or(None);

        let (daemon_cpu_percent, daemon_ram_mb) = self
            .process_sampler
            .lock()
            .map(|mut s| s.sample())
            .unwrap_or((0.0, 0.0));

        TelemetrySnapshot {
            timestamp_unix_ms: now_unix_ms(),
            active_level,
            security_mode: cfg.security_mode,
            last_transition_reason,
            wifi,
            em_shield,
            traffic_morph,
            bluetooth,
            focused_window,
            daemon_cpu_percent,
            daemon_ram_mb,
        }
    }

    pub async fn snapshot(&self) -> DaemonStateSnapshot {
        DaemonStateSnapshot {
            config: self.config().await,
            telemetry: self.telemetry().await,
            capabilities: self.capabilities.clone(),
        }
    }

    fn persist_and_broadcast(&self, cfg: &AppConfig) {
        if let Err(err) = self.store.save(cfg) {
            warn!(error = %err, "failed to persist updated config");
        }
        let _ = self.events_tx.send(IpcEvent::ConfigUpdated(cfg.clone()));
    }

    pub async fn set_security_mode(&self, mode: SecurityMode) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        let updated = {
            let mut cfg = self.config.write().await;
            cfg.security_mode = mode;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }

    pub async fn update_wifi_config(&self, mut wifi: WifiConfig) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        wifi.rssi_floor_dbm = wifi.rssi_floor_dbm.clamp(-95, -35);
        self.backend
            .rf_controller
            .set_band_preference(wifi.band_preference)
            .await?;
        self.backend
            .rf_controller
            .set_probe_suppression(wifi.probe_suppression)
            .await?;

        let updated = {
            let mut cfg = self.config.write().await;
            cfg.wifi = wifi;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }

    pub async fn update_em_config(&self, mut em: EmShieldConfig) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        em.lsb_dithering_bits = em.lsb_dithering_bits.clamp(1, 2);
        em.lsb_intensity = if em.lsb_intensity.is_finite() {
            em.lsb_intensity.clamp(0.0, 1.0)
        } else {
            0.75
        };
        em.edge_softening_strength = if em.edge_softening_strength.is_finite() {
            em.edge_softening_strength.clamp(0.0, 1.0)
        } else {
            0.35
        };
        em.bus_masking_intensity = if em.bus_masking_intensity.is_finite() {
            em.bus_masking_intensity.clamp(0.0, 1.0)
        } else {
            0.25
        };

        self.backend.em_shield.apply_config(em.clone()).await?;

        let updated = {
            let mut cfg = self.config.write().await;
            cfg.em_shield = em;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }

    pub async fn update_traffic_config(
        &self,
        mut traffic: TrafficMorphConfig,
    ) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        traffic.bandwidth_cap_kbps = traffic.bandwidth_cap_kbps.clamp(16, 10_240);
        // Preserve daemon-stored vps_peer BEFORE calling backend.apply_config
        if traffic.vps_peer.is_none() {
            traffic.vps_peer = self.config.read().await.traffic_morph.vps_peer.clone();
        }
        self.backend
            .traffic_morpher
            .apply_config(traffic.clone())
            .await?;

        let updated = {
            let mut cfg = self.config.write().await;
            cfg.traffic_morph = traffic;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }

    pub async fn import_vps_wireguard_config(
        &self,
        conf_text: &str,
    ) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        let peer = self
            .store
            .import_wireguard_conf(conf_text)
            .map_err(PlatformError::InvalidConfig)?;

        let updated = {
            let mut cfg = self.config.write().await;
            cfg.traffic_morph.vps_peer = Some(peer);
            cfg.clone()
        };
        self.backend
            .traffic_morpher
            .apply_config(updated.traffic_morph.clone())
            .await?;
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }

    pub async fn update_bluetooth_config(
        &self,
        mut bt: BluetoothConfig,
    ) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        bt.idle_timeout_secs = bt.idle_timeout_secs.clamp(30, 86_400);
        self.backend.bluetooth_guard.apply_policy(bt.clone()).await?;
        let updated = {
            let mut cfg = self.config.write().await;
            cfg.bluetooth = bt;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        Ok(())
    }

    pub async fn trigger_bluetooth_pairing(
        &self,
        duration_secs: u64,
    ) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        let clamped = duration_secs.clamp(10, 300);
        self.backend
            .bluetooth_guard
            .allow_temporary_pairing(clamped)
            .await
    }

    pub async fn update_watchlist(
        &self,
        rules: Vec<SensitiveAppRule>,
    ) -> Result<(), PlatformError> {
        let _guard = self.reconcile_lock.lock().await;
        let updated = {
            let mut cfg = self.config.write().await;
            cfg.sensitive_apps = rules;
            cfg.clone()
        };
        self.persist_and_broadcast(&updated);
        self.reconcile_locked().await;
        Ok(())
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct ProcessSampler {
    last_wall: Instant,
    last_cpu_100ns: Option<u64>,
    last_cpu_pct: f32,
}

impl ProcessSampler {
    fn new() -> Self {
        Self {
            last_wall: Instant::now(),
            last_cpu_100ns: read_process_cpu_100ns(),
            last_cpu_pct: 0.0,
        }
    }

    fn sample(&mut self) -> (f32, f32) {
        let ram_mb = read_process_ram_mb();
        let now = Instant::now();
        let elapsed_secs = now.duration_since(self.last_wall).as_secs_f64();
        if elapsed_secs <= 0.05 {
            return (self.last_cpu_pct, ram_mb);
        }
        let cpu_pct = match (self.last_cpu_100ns, read_process_cpu_100ns()) {
            (Some(prev), Some(curr)) => {
                let delta_secs = (curr.saturating_sub(prev)) as f64 / 10_000_000.0;
                let cpus = std::thread::available_parallelism()
                    .map(|n| n.get() as f64)
                    .unwrap_or(1.0);
                self.last_wall = now;
                self.last_cpu_100ns = Some(curr);
                let computed = ((delta_secs / (elapsed_secs * cpus)) * 100.0).clamp(0.0, 100.0) as f32;
                self.last_cpu_pct = computed;
                computed
            }
            (None, curr) => {
                self.last_wall = now;
                self.last_cpu_100ns = curr;
                self.last_cpu_pct
            }
            (Some(_), None) => self.last_cpu_pct,
        };
        (cpu_pct, ram_mb)
    }
}

#[cfg(target_os = "windows")]
fn read_process_ram_mb() -> f32 {
    use std::mem::size_of;
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: GetCurrentProcess() returns pseudo-handle; PMC struct is zeroed with valid cb size.
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            (pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)) as f32
        } else {
            0.0
        }
    }
}

/// Parse Linux `/proc/self/status` `VmRSS` line into MiB.
pub fn parse_proc_status_vmrss_mb(raw: &str) -> Option<f32> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some((kb as f64 / 1024.0) as f32);
        }
    }
    None
}

/// Parse Linux `/proc/self/stat` `(utime + stime)` clock ticks into 100ns units.
pub fn parse_proc_stat_cpu_100ns(raw: &str, ticks_per_sec: u64) -> Option<u64> {
    let rparen = raw.rfind(')')?;
    let after_comm = raw.get(rparen + 1..)?.trim_start();
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Fields after `(comm)` start at index 0 = `state` (#3 overall):
    // #14 `utime` -> index 11, #15 `stime` -> index 12.
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    let hz = ticks_per_sec.max(1);
    Some(
        utime
            .saturating_add(stime)
            .saturating_mul(10_000_000)
            / hz,
    )
}

#[cfg(target_os = "linux")]
fn read_process_ram_mb() -> f32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|raw| parse_proc_status_vmrss_mb(&raw))
        .unwrap_or(0.0)
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn read_process_ram_mb() -> f32 {
    0.0
}

#[cfg(target_os = "windows")]
fn read_process_cpu_100ns() -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    fn ft_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    // SAFETY: GetCurrentProcess() returns pseudo-handle and all FILETIME pointers are valid.
    unsafe {
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        if GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        ) != 0
        {
            Some(ft_to_u64(kernel).saturating_add(ft_to_u64(user)))
        } else {
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn read_process_cpu_100ns() -> Option<u64> {
    // Standard Linux USER_HZ is 100 ticks/sec across x86_64/arm64 kernels.
    const LINUX_USER_HZ: u64 = 100;
    let raw = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_proc_stat_cpu_100ns(&raw, LINUX_USER_HZ)
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn read_process_cpu_100ns() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "windows")]
    use async_trait::async_trait;
    #[cfg(target_os = "windows")]
    use noisy_crap_core::{PlatformResult, RfController, WindowWatcher};
    use noisy_crap_ipc::{WindowRect, WifiBand};
    #[cfg(target_os = "windows")]
    use noisy_crap_win::{
        WinBluetoothGuard, WinEmShield, WinRfController, WinTrafficMorpher,
    };
    #[cfg(target_os = "windows")]
    use tokio::sync::watch;

    #[cfg(target_os = "windows")]
    struct MockWindowWatcher {
        tx: watch::Sender<Option<ActiveWindowInfo>>,
    }

    #[cfg(target_os = "windows")]
    impl MockWindowWatcher {
        fn new(initial: Option<ActiveWindowInfo>) -> Self {
            let (tx, _) = watch::channel(initial);
            Self { tx }
        }
        fn set(&self, win: Option<ActiveWindowInfo>) {
            self.tx.send_replace(win);
        }
    }

    #[cfg(target_os = "windows")]
    #[async_trait]
    impl WindowWatcher for MockWindowWatcher {
        async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
            Ok(self.tx.borrow().clone())
        }
        async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
            Ok(self.tx.subscribe())
        }
    }

    #[cfg(target_os = "windows")]
    struct MockRfController {
        metrics: std::sync::Mutex<WifiMetrics>,
        inner: WinRfController,
    }

    #[cfg(target_os = "windows")]
    impl MockRfController {
        fn new(metrics: WifiMetrics) -> Self {
            Self {
                metrics: std::sync::Mutex::new(metrics),
                inner: WinRfController::new_test_safe(),
            }
        }
        fn set_metrics(&self, m: WifiMetrics) {
            *self.metrics.lock().unwrap() = m;
        }
    }

    #[cfg(target_os = "windows")]
    #[async_trait]
    impl RfController for MockRfController {
        async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
            let inner = self.inner.poll_metrics().await?;
            let mut m = self.metrics.lock().unwrap().clone();
            m.tx_power = inner.tx_power;
            m.probe_suppression_active = inner.probe_suppression_active;
            m.mac_randomization_active = inner.mac_randomization_active;
            m.rts_cts_active = inner.rts_cts_active;
            Ok(m)
        }
        async fn set_band_preference(
            &self,
            pref: noisy_crap_ipc::WifiBandPreference,
        ) -> PlatformResult<()> {
            self.inner.set_band_preference(pref).await
        }
        async fn set_tx_power(
            &self,
            target: TxPowerTarget,
        ) -> PlatformResult<noisy_crap_ipc::TxPowerState> {
            self.inner.set_tx_power(target).await
        }
        async fn set_probe_suppression(&self, enabled: bool) -> PlatformResult<()> {
            self.inner.set_probe_suppression(enabled).await
        }
        async fn set_mac_randomization(&self, enabled: bool) -> PlatformResult<()> {
            self.inner.set_mac_randomization(enabled).await
        }
        async fn set_rts_threshold(&self, threshold_bytes: Option<u32>) -> PlatformResult<()> {
            self.inner.set_rts_threshold(threshold_bytes).await
        }
        fn capabilities(&self) -> noisy_crap_ipc::RfCapabilities {
            self.inner.capabilities()
        }
    }

    fn sample_window(proc_name: &str, title: &str) -> ActiveWindowInfo {
        ActiveWindowInfo {
            pid: 1001,
            process_name: proc_name.to_string(),
            executable_path: None,
            window_title: title.to_string(),
            native_handle: 0x1234,
            rect: WindowRect {
                x: 10,
                y: 20,
                width: 800,
                height: 600,
            },
        }
    }

    #[test]
    fn sensitive_rule_matching_handles_case_exe_and_title() {
        let win = sample_window("KeePassXC.exe", "Personal Vault - KeePassXC");
        let by_proc_no_ext = SensitiveAppRule {
            id: "1".into(),
            process_name: Some("keepassxc".into()),
            title_contains: None,
            enabled: true,
        };
        assert!(matches_sensitive_rule(&win, &by_proc_no_ext));

        let by_both = SensitiveAppRule {
            id: "2".into(),
            process_name: Some("keepassxc.exe".into()),
            title_contains: Some("vault".into()),
            enabled: true,
        };
        assert!(matches_sensitive_rule(&win, &by_both));

        let disabled = SensitiveAppRule {
            enabled: false,
            ..by_both.clone()
        };
        assert!(!matches_sensitive_rule(&win, &disabled));

        let empty_rule = SensitiveAppRule {
            id: "3".into(),
            process_name: None,
            title_contains: Some("   ".into()),
            enabled: true,
        };
        assert!(!matches_sensitive_rule(&win, &empty_rule));
    }

    #[test]
    fn fsm_evaluates_trusted_untrusted_sensitive_and_manual_override() {
        let mut cfg = AppConfig::default();
        cfg.wifi.trusted_ssids.push("HomeNet".to_string());

        let mut wifi = WifiMetrics {
            connected: true,
            ssid: Some("HomeNet".to_string()),
            rssi_dbm: Some(-45),
            active_band: WifiBand::Band5Ghz,
            encryption: WifiEncryption::Wpa3,
            ..WifiMetrics::default()
        };

        // Trusted network -> Level 0
        let (lvl, reason) =
            evaluate_desired_state(&cfg, &wifi, None, SecurityLevel::Level0Dormant);
        assert_eq!(lvl, SecurityLevel::Level0Dormant);
        assert!(matches!(reason, TransitionReason::TrustedNetwork { .. }));

        // Untrusted network -> Level 1
        wifi.ssid = Some("AirportFreeWiFi".to_string());
        let (lvl, reason) =
            evaluate_desired_state(&cfg, &wifi, None, SecurityLevel::Level0Dormant);
        assert_eq!(lvl, SecurityLevel::Level1PublicShield);
        assert!(matches!(reason, TransitionReason::UntrustedNetwork { .. }));

        // Sensitive app focused -> Level 2 even on trusted Wi-Fi
        wifi.ssid = Some("HomeNet".to_string());
        let keepass = sample_window("keepassxc.exe", "Secrets");
        let (lvl, reason) =
            evaluate_desired_state(&cfg, &wifi, Some(&keepass), SecurityLevel::Level0Dormant);
        assert_eq!(lvl, SecurityLevel::Level2PhantomMode);
        assert!(matches!(
            reason,
            TransitionReason::SensitiveAppFocused { .. }
        ));

        // Manual override supersedes context
        cfg.security_mode = SecurityMode::ManualOverride(SecurityLevel::Level0Dormant);
        let (lvl, reason) =
            evaluate_desired_state(&cfg, &wifi, Some(&keepass), SecurityLevel::Level2PhantomMode);
        assert_eq!(lvl, SecurityLevel::Level0Dormant);
        assert_eq!(reason, TransitionReason::ManualLock);
    }

    #[test]
    fn rssi_tx_power_stepping_and_encryption_alerts() {
        assert_eq!(select_tx_power_step(-44, 0.0, -72), PowerStep::Lowest);
        assert_eq!(select_tx_power_step(-54, 0.0, -72), PowerStep::MediumLow);
        assert_eq!(select_tx_power_step(-62, 0.0, -72), PowerStep::Medium);
        assert_eq!(select_tx_power_step(-67, 0.0, -72), PowerStep::MediumHigh);
        assert_eq!(select_tx_power_step(-70, 0.0, -72), PowerStep::Highest);
        assert_eq!(select_tx_power_step(-67, 0.0, -60), PowerStep::Highest);
        assert_eq!(select_tx_power_step(-76, 0.0, -72), PowerStep::Highest);
        assert_eq!(select_tx_power_step(-40, 3.5, -72), PowerStep::Highest);

        assert_eq!(select_tx_power_dbm(-42, 0.0, -72, 1, 20), SAFE_MIN_TX_DBM);
        assert_eq!(select_tx_power_dbm(-50, 0.0, -72, 1, 20), 11);
        assert_eq!(select_tx_power_dbm(-60, 0.0, -72, 1, 20), 14);
        assert_eq!(select_tx_power_dbm(-80, 0.0, -72, 1, 20), 20);
        assert_eq!(select_tx_power_dbm(-42, 3.0, -72, 1, 20), 20);

        // MCS downshift & TX retry hidden-node guardrails
        let healthy = TxLinkHealth {
            rssi_dbm: -42,
            packet_loss_percent: 0.0,
            tx_retry_percent: 1.5,
            tx_bitrate_mbps: Some(400.0),
            baseline_tx_bitrate_mbps: Some(400.0),
        };
        assert_eq!(select_tx_power_step_guarded(healthy, -72), PowerStep::Lowest);
        assert_eq!(select_tx_power_dbm_guarded(healthy, -72, 1, 20), SAFE_MIN_TX_DBM);

        // 25%+ MCS bitrate drop forces full power to prevent 1/2 FEC long-range leak
        let mcs_dropped = TxLinkHealth {
            tx_bitrate_mbps: Some(250.0),
            ..healthy
        };
        assert_eq!(select_tx_power_step_guarded(mcs_dropped, -72), PowerStep::Highest);
        assert_eq!(select_tx_power_dbm_guarded(mcs_dropped, -72, 1, 20), 20);

        // Low PHY rate (< 54 Mbps) blocks TX trimming
        let low_phy = TxLinkHealth {
            tx_bitrate_mbps: Some(24.0),
            baseline_tx_bitrate_mbps: Some(24.0),
            ..healthy
        };
        assert_eq!(select_tx_power_step_guarded(low_phy, -72), PowerStep::Highest);

        // Hidden-node retry spike (> 5%) immediately restores full power
        let high_retry = TxLinkHealth {
            tx_retry_percent: 7.5,
            ..healthy
        };
        assert_eq!(select_tx_power_step_guarded(high_retry, -72), PowerStep::Highest);
        assert_eq!(select_tx_power_dbm_guarded(high_retry, -72, 1, 20), 20);

        let open_wifi = WifiMetrics {
            connected: true,
            ssid: Some("Cafe".into()),
            encryption: WifiEncryption::Open,
            ..WifiMetrics::default()
        };
        assert_eq!(
            check_encryption_alert(&open_wifi).map(|a| a.0),
            Some(AlertSeverity::Critical)
        );
    }

    #[test]
    fn linux_proc_status_and_stat_parsers_handle_spaces() {
        let status = "Name:\tnoisy-crap\nVmSize:\t  102400 kB\nVmRSS:\t   20480 kB\nThreads:\t4\n";
        let ram = parse_proc_status_vmrss_mb(status).expect("parse VmRSS");
        assert!((ram - 20.0).abs() < 0.01);

        let stat = "1234 (noisy crap) S 1 1234 1234 0 -1 4194304 100 0 0 0 150 50 0 0 20 0 4 0 500 1000 5000";
        let cpu = parse_proc_stat_cpu_100ns(stat, 100).expect("parse /proc/stat");
        // 150 + 50 = 200 ticks at 100 Hz = 2.0 seconds = 20_000_000 * 100ns
        assert_eq!(cpu, 20_000_000);
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn controller_reconciles_subsystems_across_levels() {
        let dir = std::env::temp_dir().join(format!("noisy-crap-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ConfigStore::new(dir.join("config.json"));

        let rf = Arc::new(MockRfController::new(WifiMetrics {
            connected: true,
            ssid: Some("PublicCafe".into()),
            rssi_dbm: Some(-46),
            encryption: WifiEncryption::Wpa2Aes,
            ..WifiMetrics::default()
        }));
        let ww = Arc::new(MockWindowWatcher::new(None));
        let em = Arc::new(WinEmShield::default());
        let tm = Arc::new(WinTrafficMorpher::new_test_safe(None));
        let bt = Arc::new(WinBluetoothGuard::new_test_safe());

        let backend = PlatformBackend {
            os_name: "windows".to_string(),
            em_shield: em.clone(),
            rf_controller: rf.clone(),
            traffic_morpher: tm.clone(),
            bluetooth_guard: bt.clone(),
            window_watcher: ww.clone(),
        };

        let controller = DaemonController::new(backend, store);
        controller.initialize().await;

        // Public Wi-Fi -> Level 1, TX power stepped down to Lowest at -46 dBm, RTS/CTS armed, EM off
        let snap1 = controller.snapshot().await;
        assert_eq!(snap1.telemetry.active_level, SecurityLevel::Level1PublicShield);
        assert_eq!(snap1.telemetry.wifi.tx_power.step, PowerStep::Lowest);
        assert!(snap1.telemetry.wifi.rts_cts_active);
        assert!(!snap1.telemetry.em_shield.overlay_active);

        // Hidden-node retry spike snaps TX power back to Highest & disarms RTS/CTS
        rf.set_metrics(WifiMetrics {
            connected: true,
            ssid: Some("PublicCafe".into()),
            rssi_dbm: Some(-46),
            tx_retry_percent: 8.5,
            encryption: WifiEncryption::Wpa2Aes,
            ..WifiMetrics::default()
        });
        controller.reconcile().await;
        let snap_retry = controller.snapshot().await;
        assert_eq!(snap_retry.telemetry.wifi.tx_power.step, PowerStep::Highest);
        assert!(!snap_retry.telemetry.wifi.rts_cts_active);

        // Restore healthy link -> TX power trims again & RTS/CTS re-arms
        rf.set_metrics(WifiMetrics {
            connected: true,
            ssid: Some("PublicCafe".into()),
            rssi_dbm: Some(-46),
            encryption: WifiEncryption::Wpa2Aes,
            ..WifiMetrics::default()
        });
        controller.reconcile().await;

        // Enable traffic morphing & focus KeePassXC -> Level 2 arms EM + Traffic
        let mut traffic = snap1.config.traffic_morph.clone();
        traffic.enabled = true;
        controller.update_traffic_config(traffic).await.unwrap();
        ww.set(Some(sample_window("keepassxc.exe", "Vault")));
        controller.reconcile().await;

        let snap2 = controller.snapshot().await;
        assert_eq!(snap2.telemetry.active_level, SecurityLevel::Level2PhantomMode);
        assert!(snap2.telemetry.em_shield.overlay_active);
        assert!(snap2.telemetry.traffic_morph.active);

        // Unfocus -> drops back to Level 1, disarms EM + Traffic
        ww.set(None);
        rf.set_metrics(WifiMetrics {
            connected: true,
            ssid: Some("PublicCafe".into()),
            rssi_dbm: Some(-46),
            encryption: WifiEncryption::Wpa2Aes,
            ..WifiMetrics::default()
        });
        controller.reconcile().await;
        let snap3 = controller.snapshot().await;
        assert_eq!(snap3.telemetry.active_level, SecurityLevel::Level1PublicShield);
        assert!(!snap3.telemetry.em_shield.overlay_active);
        assert!(!snap3.telemetry.traffic_morph.active);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
