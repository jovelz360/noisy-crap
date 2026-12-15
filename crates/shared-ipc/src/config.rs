use serde::{Deserialize, Serialize};

use crate::state::{SecurityMode, SensitiveAppRule};

/// Complete persisted and runtime configuration for the Zero-Silhouette daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppConfig {
    pub security_mode: SecurityMode,
    pub wifi: WifiConfig,
    pub em_shield: EmShieldConfig,
    pub traffic_morph: TrafficMorphConfig,
    pub bluetooth: BluetoothConfig,
    pub sensitive_apps: Vec<SensitiveAppRule>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            security_mode: SecurityMode::AutoContext,
            wifi: WifiConfig::default(),
            em_shield: EmShieldConfig::default(),
            traffic_morph: TrafficMorphConfig::default(),
            bluetooth: BluetoothConfig::default(),
            sensitive_apps: vec![
                SensitiveAppRule {
                    id: "keepassxc".to_string(),
                    process_name: Some("keepassxc.exe".to_string()),
                    title_contains: None,
                    enabled: true,
                },
                SensitiveAppRule {
                    id: "1password".to_string(),
                    process_name: Some("1Password.exe".to_string()),
                    title_contains: None,
                    enabled: true,
                },
                SensitiveAppRule {
                    id: "bitwarden".to_string(),
                    process_name: Some("Bitwarden.exe".to_string()),
                    title_contains: None,
                    enabled: true,
                },
            ],
        }
    }
}

/// Allowed Wi-Fi radio frequency bands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiBandPreference {
    Band2_4GhzOnly,
    Band5GhzOnly,
    DualBand,
}

/// Wi-Fi RF footprint & identity hardening configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiConfig {
    pub band_preference: WifiBandPreference,
    pub dynamic_tx_power: bool,
    pub probe_suppression: bool,
    pub mac_randomization: bool,
    /// SSIDs treated as trusted home/office networks for Auto-Context Level 0.
    pub trusted_ssids: Vec<String>,
    /// Minimum acceptable RSSI (dBm) before stepping TX power back up (default: -72).
    pub rssi_floor_dbm: i32,
}

impl Default for WifiConfig {
    fn default() -> Self {
        Self {
            band_preference: WifiBandPreference::DualBand,
            dynamic_tx_power: true,
            probe_suppression: true,
            mac_randomization: true,
            trusted_ssids: Vec::new(),
            rssi_floor_dbm: -72,
        }
    }
}

/// Whether the Soft TEMPEST overlay covers only the sensitive window or the entire display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayTargetMode {
    ActiveSensitiveWindow,
    FullDisplay,
}

/// EM shielding engine settings (Soft TEMPEST shader + Reverse-AirHopper bus masking).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmShieldConfig {
    pub target_mode: OverlayTargetMode,
    pub lsb_dithering_enabled: bool,
    /// 1 or 2 least-significant RGB bits.
    pub lsb_dithering_bits: u8,
    /// 0.0..=1.0 intensity scaling.
    pub lsb_intensity: f32,
    pub edge_softening_enabled: bool,
    /// 0.0..=1.0 micro-low-pass strength.
    pub edge_softening_strength: f32,
    pub bus_masking_enabled: bool,
    /// 0.0..=1.0 duty cycle (capped to respect < 10% CPU target).
    pub bus_masking_intensity: f32,
}

impl Default for EmShieldConfig {
    fn default() -> Self {
        Self {
            target_mode: OverlayTargetMode::ActiveSensitiveWindow,
            lsb_dithering_enabled: true,
            lsb_dithering_bits: 1,
            lsb_intensity: 0.75,
            edge_softening_enabled: true,
            edge_softening_strength: 0.35,
            bus_masking_enabled: false,
            bus_masking_intensity: 0.25,
        }
    }
}

/// Operational mode for optional traffic morphing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficMorphMode {
    VpsWireGuard,
    ServerlessFallback,
}

/// Scope of randomized background decoy bursts in Serverless Fallback mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyScope {
    LanDummyBursts,
    CoverHttpsDns,
    Both,
}

/// Mode A remote VPS WireGuard peer configuration (private key stays daemon-side only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpsPeerConfig {
    pub endpoint: String,
    pub server_public_key: String,
    pub client_address_cidr: String,
    pub bucket_sizes: Vec<u16>,
    /// Private key stored daemon-side only, never echoed to UI.
    pub has_private_key: bool,
}

/// Mode B serverless fallback options (when no VPS peer is configured).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerlessMorphConfig {
    pub tls_record_padding: bool,
    pub local_decoy_noise: bool,
    pub decoy_scope: DecoyScope,
}

impl Default for ServerlessMorphConfig {
    fn default() -> Self {
        Self {
            tls_record_padding: true,
            local_decoy_noise: false,
            decoy_scope: DecoyScope::LanDummyBursts,
        }
    }
}

/// Traffic morphing & chaffing engine configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficMorphConfig {
    pub enabled: bool,
    pub mode: TrafficMorphMode,
    /// Total chaff/decoy bandwidth budget in kbps.
    pub bandwidth_cap_kbps: u32,
    pub vps_peer: Option<VpsPeerConfig>,
    pub serverless: ServerlessMorphConfig,
}

impl Default for TrafficMorphConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: TrafficMorphMode::ServerlessFallback,
            bandwidth_cap_kbps: 256,
            vps_peer: None,
            serverless: ServerlessMorphConfig::default(),
        }
    }
}

/// Bluetooth Zero-Leakage Gating configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothConfig {
    pub auto_cloak: bool,
    pub enforce_le_secure_connections: bool,
    pub auto_sleep_idle: bool,
    pub idle_timeout_secs: u64,
}

impl Default for BluetoothConfig {
    fn default() -> Self {
        Self {
            auto_cloak: true,
            enforce_le_secure_connections: true,
            auto_sleep_idle: true,
            idle_timeout_secs: 300,
        }
    }
}

impl AppConfig {
    /// Clamp untrusted/persisted numeric fields and normalize defaults cleanly.
    pub fn sanitize(&mut self) {
        self.wifi.rssi_floor_dbm = self.wifi.rssi_floor_dbm.clamp(-95, -35);

        self.em_shield.lsb_dithering_bits = self.em_shield.lsb_dithering_bits.clamp(1, 2);
        self.em_shield.lsb_intensity = if self.em_shield.lsb_intensity.is_finite() {
            self.em_shield.lsb_intensity.clamp(0.0, 1.0)
        } else {
            EmShieldConfig::default().lsb_intensity
        };
        self.em_shield.edge_softening_strength =
            if self.em_shield.edge_softening_strength.is_finite() {
                self.em_shield.edge_softening_strength.clamp(0.0, 1.0)
            } else {
                EmShieldConfig::default().edge_softening_strength
            };
        self.em_shield.bus_masking_intensity = if self.em_shield.bus_masking_intensity.is_finite() {
            self.em_shield.bus_masking_intensity.clamp(0.05, 1.0)
        } else {
            EmShieldConfig::default().bus_masking_intensity
        };

        self.traffic_morph.bandwidth_cap_kbps =
            self.traffic_morph.bandwidth_cap_kbps.clamp(16, 10_240);
        if let Some(peer) = self.traffic_morph.vps_peer.as_mut() {
            peer.bucket_sizes
                .retain(|&b| (64..=crate::chaff::MAX_BUCKET_BYTES).contains(&b));
            peer.bucket_sizes.sort_unstable();
            peer.bucket_sizes.dedup();
            if peer.bucket_sizes.is_empty() {
                peer.bucket_sizes = crate::chaff::DEFAULT_BUCKETS.to_vec();
            }
        }

        self.bluetooth.idle_timeout_secs = self.bluetooth.idle_timeout_secs.clamp(30, 86_400);
    }
}
