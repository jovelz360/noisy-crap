export type SecurityLevel =
  | "level0_dormant"
  | "level1_public_shield"
  | "level2_phantom_mode";

export type SecurityMode =
  | { kind: "auto_context" }
  | { kind: "manual_override"; level: SecurityLevel };

export type TransitionReason =
  | { kind: "manual_lock" }
  | { kind: "manual_hotkey" }
  | { kind: "trusted_network"; ssid: string }
  | { kind: "untrusted_network"; ssid: string | null }
  | { kind: "sensitive_app_focused"; process_name: string; window_title: string }
  | { kind: "sensitive_app_unfocused" }
  | { kind: "startup_default" };

export interface SensitiveAppRule {
  id: string;
  process_name: string | null;
  title_contains: string | null;
  enabled: boolean;
}

export interface WindowRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ActiveWindowInfo {
  pid: number;
  process_name: string;
  executable_path: string | null;
  window_title: string;
  native_handle: number;
  rect: WindowRect;
}

export type WifiBandPreference =
  | "band2_4_ghz_only"
  | "band5_ghz_only"
  | "dual_band";

export interface WifiConfig {
  band_preference: WifiBandPreference;
  dynamic_tx_power: boolean;
  probe_suppression: boolean;
  mac_randomization: boolean;
  trusted_ssids: string[];
  rssi_floor_dbm: number;
}

export type OverlayTargetMode = "active_sensitive_window" | "full_display";

export interface EmShieldConfig {
  target_mode: OverlayTargetMode;
  lsb_dithering_enabled: boolean;
  lsb_dithering_bits: number;
  lsb_intensity: number;
  edge_softening_enabled: boolean;
  edge_softening_strength: number;
  bus_masking_enabled: boolean;
  bus_masking_intensity: number;
}

export type TrafficMorphMode = "vps_wire_guard" | "serverless_fallback";

export type DecoyScope = "lan_dummy_bursts" | "cover_https_dns" | "both";

export interface VpsPeerConfig {
  endpoint: string;
  server_public_key: string;
  client_address_cidr: string;
  bucket_sizes: number[];
  has_private_key: boolean;
}

export interface ServerlessMorphConfig {
  tls_record_padding: boolean;
  local_decoy_noise: boolean;
  decoy_scope: DecoyScope;
}

export interface TrafficMorphConfig {
  enabled: boolean;
  mode: TrafficMorphMode;
  bandwidth_cap_kbps: number;
  vps_peer: VpsPeerConfig | null;
  serverless: ServerlessMorphConfig;
}

export interface BluetoothConfig {
  auto_cloak: boolean;
  enforce_le_secure_connections: boolean;
  auto_sleep_idle: boolean;
  idle_timeout_secs: number;
}

export interface AppConfig {
  security_mode: SecurityMode;
  wifi: WifiConfig;
  em_shield: EmShieldConfig;
  traffic_morph: TrafficMorphConfig;
  bluetooth: BluetoothConfig;
  sensitive_apps: SensitiveAppRule[];
}

export type PowerStep =
  | "lowest"
  | "medium_low"
  | "medium"
  | "medium_high"
  | "highest";

export interface TxPowerState {
  step: PowerStep;
  exact_dbm: number | null;
  percent_estimate: number;
}

export type WifiBand = "band2_4_ghz" | "band5_ghz" | "band6_ghz" | "unknown";

export type WifiEncryption =
  | "wpa3"
  | "wpa2_aes"
  | "wpa_tkip"
  | "wep"
  | "open"
  | "unknown";

export interface WifiMetrics {
  interface_name: string;
  connected: boolean;
  ssid: string | null;
  bssid: string | null;
  rssi_dbm: number | null;
  link_quality_percent: number | null;
  packet_loss_percent: number;
  active_band: WifiBand;
  band_preference: WifiBandPreference;
  encryption: WifiEncryption;
  tx_power: TxPowerState;
  probe_suppression_active: boolean;
  mac_randomization_active: boolean;
  tx_bitrate_mbps?: number | null;
  tx_retry_percent?: number;
  rts_cts_active?: boolean;
}

export interface EmShieldStatus {
  overlay_active: boolean;
  target_mode: OverlayTargetMode;
  overlay_fps: number;
  lsb_dithering_active: boolean;
  edge_softening_active: boolean;
  bus_masking_active: boolean;
  bus_masking_cpu_percent: number;
}

export interface TrafficMorphStatus {
  active: boolean;
  mode: TrafficMorphMode;
  tunnel_connected: boolean;
  real_kbps: number;
  chaff_kbps: number;
  padded_packets_total: number;
  chaff_packets_total: number;
}

export type BluetoothRadioState =
  | "off_or_asleep"
  | "cloaked_non_discoverable"
  | "pairing_window_open"
  | "unavailable";

export interface BluetoothStatus {
  radio_state: BluetoothRadioState;
  discoverable: boolean;
  connectable: boolean;
  le_secure_connections_enforced: boolean;
  active_connections: number;
  idle_seconds: number;
  pairing_window_remaining_secs: number | null;
}

export interface TelemetrySnapshot {
  timestamp_unix_ms: number;
  active_level: SecurityLevel;
  security_mode: SecurityMode;
  last_transition_reason: TransitionReason;
  wifi: WifiMetrics;
  em_shield: EmShieldStatus;
  traffic_morph: TrafficMorphStatus;
  bluetooth: BluetoothStatus;
  focused_window: ActiveWindowInfo | null;
  daemon_cpu_percent: number;
  daemon_ram_mb: number;
}

export type TxPowerGranularity = "coarse_steps" | "exact_dbm" | "unsupported";

export interface EmCapabilities {
  overlay_supported: boolean;
  window_targeted_overlay: boolean;
  bus_masking_supported: boolean;
  backend_name: string;
}

export interface RfCapabilities {
  tx_power_granularity: TxPowerGranularity;
  min_dbm: number | null;
  max_dbm: number | null;
  band_locking_supported: boolean;
  probe_suppression_supported: boolean;
  mac_randomization_supported: boolean;
  backend_name: string;
}

export interface TrafficCapabilities {
  vps_wireguard_supported: boolean;
  serverless_tls_padding_supported: boolean;
  serverless_decoy_supported: boolean;
  backend_name: string;
}

export interface BluetoothCapabilities {
  cloak_supported: boolean;
  radio_sleep_supported: boolean;
  le_secure_connections_enforcement: boolean;
  backend_name: string;
}

export interface PlatformCapabilities {
  os_name: string;
  em: EmCapabilities;
  rf: RfCapabilities;
  traffic: TrafficCapabilities;
  bluetooth: BluetoothCapabilities;
}

export interface DaemonStateSnapshot {
  config: AppConfig;
  telemetry: TelemetrySnapshot;
  capabilities: PlatformCapabilities;
}

export type AlertSeverity = "info" | "warning" | "critical";

export interface SecurityAlertPayload {
  severity: AlertSeverity;
  code: string;
  message: string;
}

export interface StateChangedPayload {
  previous: SecurityLevel;
  current: SecurityLevel;
  reason: TransitionReason;
}

export interface ConnectionStatusPayload {
  connected: boolean;
  message: string | null;
}

export interface IpcMetadata {
  protocol_version: number;
  endpoint: string;
  os: string;
}
