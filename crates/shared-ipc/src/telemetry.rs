use serde::{Deserialize, Serialize};

use crate::config::{
    AppConfig, OverlayTargetMode, TrafficMorphMode, WifiBandPreference,
};
use crate::state::{ActiveWindowInfo, SecurityLevel, SecurityMode, TransitionReason};

/// Coarse Wi-Fi transmit power steps exposed on Windows drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerStep {
    Lowest,
    MediumLow,
    Medium,
    MediumHigh,
    Highest,
}

/// Target TX power requested by the dynamic RF controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TxPowerTarget {
    Step(PowerStep),
    ExactDbm(i32),
}

/// Current Wi-Fi transmit power state reported by the platform backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxPowerState {
    pub step: PowerStep,
    pub exact_dbm: Option<i32>,
    pub percent_estimate: u8,
}

impl Default for TxPowerState {
    fn default() -> Self {
        Self {
            step: PowerStep::Highest,
            exact_dbm: None,
            percent_estimate: 100,
        }
    }
}

/// Observed Wi-Fi radio frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiBand {
    Band2_4Ghz,
    Band5Ghz,
    Band6Ghz,
    Unknown,
}

/// Observed Wi-Fi link encryption suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiEncryption {
    Wpa3,
    Wpa2Aes,
    WpaTkip,
    Wep,
    Open,
    Unknown,
}

/// Live Wi-Fi telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WifiMetrics {
    pub interface_name: String,
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub link_quality_percent: Option<u8>,
    pub packet_loss_percent: f32,
    pub active_band: WifiBand,
    pub band_preference: WifiBandPreference,
    pub encryption: WifiEncryption,
    pub tx_power: TxPowerState,
    pub probe_suppression_active: bool,
    pub mac_randomization_active: bool,
    /// Live uplink PHY bitrate (Mbps) used as an MCS downshift guardrail.
    #[serde(default)]
    pub tx_bitrate_mbps: Option<f32>,
    /// MAC-layer TX frame retry ratio (%) indicating hidden-node contention or low SNR.
    #[serde(default)]
    pub tx_retry_percent: f32,
    /// Whether RTS/CTS hidden-node protection is armed while TX power is trimmed.
    #[serde(default)]
    pub rts_cts_active: bool,
}

impl Default for WifiMetrics {
    fn default() -> Self {
        Self {
            interface_name: "uninitialized".to_string(),
            connected: false,
            ssid: None,
            bssid: None,
            rssi_dbm: None,
            link_quality_percent: None,
            packet_loss_percent: 0.0,
            active_band: WifiBand::Unknown,
            band_preference: WifiBandPreference::DualBand,
            encryption: WifiEncryption::Unknown,
            tx_power: TxPowerState::default(),
            probe_suppression_active: false,
            mac_randomization_active: false,
            tx_bitrate_mbps: None,
            tx_retry_percent: 0.0,
            rts_cts_active: false,
        }
    }
}

/// Live EM Shielding engine telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmShieldStatus {
    pub overlay_active: bool,
    pub target_mode: OverlayTargetMode,
    pub overlay_fps: f32,
    pub lsb_dithering_active: bool,
    pub edge_softening_active: bool,
    pub bus_masking_active: bool,
    pub bus_masking_cpu_percent: f32,
}

impl Default for EmShieldStatus {
    fn default() -> Self {
        Self {
            overlay_active: false,
            target_mode: OverlayTargetMode::ActiveSensitiveWindow,
            overlay_fps: 0.0,
            lsb_dithering_active: false,
            edge_softening_active: false,
            bus_masking_active: false,
            bus_masking_cpu_percent: 0.0,
        }
    }
}

/// Live Traffic Morphing engine telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficMorphStatus {
    pub active: bool,
    pub mode: TrafficMorphMode,
    pub tunnel_connected: bool,
    pub real_kbps: f32,
    pub chaff_kbps: f32,
    pub padded_packets_total: u64,
    pub chaff_packets_total: u64,
}

impl Default for TrafficMorphStatus {
    fn default() -> Self {
        Self {
            active: false,
            mode: TrafficMorphMode::ServerlessFallback,
            tunnel_connected: false,
            real_kbps: 0.0,
            chaff_kbps: 0.0,
            padded_packets_total: 0,
            chaff_packets_total: 0,
        }
    }
}

/// Bluetooth adapter operational power & visibility state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BluetoothRadioState {
    OffOrAsleep,
    CloakedNonDiscoverable,
    PairingWindowOpen,
    Unavailable,
}

/// Live Bluetooth Guard telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothStatus {
    pub radio_state: BluetoothRadioState,
    pub discoverable: bool,
    pub connectable: bool,
    pub le_secure_connections_enforced: bool,
    pub active_connections: u32,
    pub idle_seconds: u64,
    pub pairing_window_remaining_secs: Option<u64>,
}

impl Default for BluetoothStatus {
    fn default() -> Self {
        Self {
            radio_state: BluetoothRadioState::CloakedNonDiscoverable,
            discoverable: false,
            connectable: false,
            le_secure_connections_enforced: true,
            active_connections: 0,
            idle_seconds: 0,
            pairing_window_remaining_secs: None,
        }
    }
}

/// Complete real-time telemetry tick broadcast from the daemon to UI subscribers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub timestamp_unix_ms: u64,
    pub active_level: SecurityLevel,
    pub security_mode: SecurityMode,
    pub last_transition_reason: TransitionReason,
    pub wifi: WifiMetrics,
    pub em_shield: EmShieldStatus,
    pub traffic_morph: TrafficMorphStatus,
    pub bluetooth: BluetoothStatus,
    pub focused_window: Option<ActiveWindowInfo>,
    pub daemon_cpu_percent: f32,
    pub daemon_ram_mb: f32,
}

/// Granularity supported by the host OS for Wi-Fi transmit power scaling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxPowerGranularity {
    CoarseSteps,
    ExactDbm,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmCapabilities {
    pub overlay_supported: bool,
    pub window_targeted_overlay: bool,
    pub bus_masking_supported: bool,
    pub backend_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfCapabilities {
    pub tx_power_granularity: TxPowerGranularity,
    pub min_dbm: Option<i32>,
    pub max_dbm: Option<i32>,
    pub band_locking_supported: bool,
    pub probe_suppression_supported: bool,
    pub mac_randomization_supported: bool,
    pub backend_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCapabilities {
    pub vps_wireguard_supported: bool,
    pub serverless_tls_padding_supported: bool,
    pub serverless_decoy_supported: bool,
    pub backend_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothCapabilities {
    pub cloak_supported: bool,
    pub radio_sleep_supported: bool,
    pub le_secure_connections_enforcement: bool,
    pub backend_name: String,
}

/// Aggregate platform capability advertisement sent on initial snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os_name: String,
    pub em: EmCapabilities,
    pub rf: RfCapabilities,
    pub traffic: TrafficCapabilities,
    pub bluetooth: BluetoothCapabilities,
}

/// Full daemon state returned on `GetSnapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonStateSnapshot {
    pub config: AppConfig,
    pub telemetry: TelemetrySnapshot,
    pub capabilities: PlatformCapabilities,
}
