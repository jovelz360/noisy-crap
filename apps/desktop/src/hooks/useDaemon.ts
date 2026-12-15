import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AppConfig,
  BluetoothConfig,
  ConnectionStatusPayload,
  DaemonStateSnapshot,
  EmShieldConfig,
  IpcMetadata,
  SecurityAlertPayload,
  SecurityMode,
  SensitiveAppRule,
  StateChangedPayload,
  TelemetrySnapshot,
  TrafficMorphConfig,
  WifiConfig,
} from "../types/ipc";

const FALLBACK_CONFIG: AppConfig = {
  security_mode: { kind: "auto_context" },
  wifi: {
    band_preference: "dual_band",
    dynamic_tx_power: true,
    probe_suppression: true,
    mac_randomization: true,
    trusted_ssids: [],
    rssi_floor_dbm: -72,
  },
  em_shield: {
    target_mode: "active_sensitive_window",
    lsb_dithering_enabled: true,
    lsb_dithering_bits: 1,
    lsb_intensity: 0.75,
    edge_softening_enabled: true,
    edge_softening_strength: 0.35,
    bus_masking_enabled: false,
    bus_masking_intensity: 0.25,
  },
  traffic_morph: {
    enabled: false,
    mode: "serverless_fallback",
    bandwidth_cap_kbps: 256,
    vps_peer: null,
    serverless: {
      tls_record_padding: true,
      local_decoy_noise: false,
      decoy_scope: "lan_dummy_bursts",
    },
  },
  bluetooth: {
    auto_cloak: true,
    enforce_le_secure_connections: true,
    auto_sleep_idle: true,
    idle_timeout_secs: 300,
  },
  sensitive_apps: [
    { id: "keepassxc", process_name: "keepassxc.exe", title_contains: null, enabled: true },
    { id: "1password", process_name: "1Password.exe", title_contains: null, enabled: true },
    { id: "bitwarden", process_name: "Bitwarden.exe", title_contains: null, enabled: true },
  ],
};

const FALLBACK_TELEMETRY: TelemetrySnapshot = {
  timestamp_unix_ms: 0,
  active_level: "level0_dormant",
  security_mode: { kind: "auto_context" },
  last_transition_reason: { kind: "startup_default" },
  wifi: {
    interface_name: "Preview Adapter",
    connected: false,
    ssid: null,
    bssid: null,
    rssi_dbm: null,
    link_quality_percent: null,
    packet_loss_percent: 0,
    active_band: "unknown",
    band_preference: "dual_band",
    encryption: "unknown",
    tx_power: { step: "highest", exact_dbm: null, percent_estimate: 100 },
    probe_suppression_active: true,
    mac_randomization_active: false,
    tx_bitrate_mbps: null,
    tx_retry_percent: 0,
    rts_cts_active: false,
  },
  em_shield: {
    overlay_active: false,
    target_mode: "active_sensitive_window",
    overlay_fps: 0,
    lsb_dithering_active: false,
    edge_softening_active: false,
    bus_masking_active: false,
    bus_masking_cpu_percent: 0,
  },
  traffic_morph: {
    active: false,
    mode: "serverless_fallback",
    tunnel_connected: false,
    real_kbps: 0,
    chaff_kbps: 0,
    padded_packets_total: 0,
    chaff_packets_total: 0,
  },
  bluetooth: {
    radio_state: "cloaked_non_discoverable",
    discoverable: false,
    connectable: false,
    le_secure_connections_enforced: true,
    active_connections: 0,
    idle_seconds: 0,
    pairing_window_remaining_secs: null,
  },
  focused_window: null,
  daemon_cpu_percent: 0,
  daemon_ram_mb: 0,
};

const FALLBACK_SNAPSHOT: DaemonStateSnapshot = {
  config: FALLBACK_CONFIG,
  telemetry: FALLBACK_TELEMETRY,
  capabilities: {
    os_name: "windows",
    em: {
      overlay_supported: true,
      window_targeted_overlay: true,
      bus_masking_supported: true,
      backend_name: "preview",
    },
    rf: {
      tx_power_granularity: "coarse_steps",
      min_dbm: null,
      max_dbm: null,
      band_locking_supported: true,
      probe_suppression_supported: true,
      mac_randomization_supported: true,
      backend_name: "preview",
    },
    traffic: {
      vps_wireguard_supported: true,
      serverless_tls_padding_supported: true,
      serverless_decoy_supported: true,
      backend_name: "preview",
    },
    bluetooth: {
      cloak_supported: true,
      radio_sleep_supported: true,
      le_secure_connections_enforcement: true,
      backend_name: "preview",
    },
  },
};

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export interface DaemonAlertItem extends SecurityAlertPayload {
  id: number;
}

export function useDaemon() {
  const [meta, setMeta] = useState<IpcMetadata | null>(null);
  const [snapshot, setSnapshot] = useState<DaemonStateSnapshot>(FALLBACK_SNAPSHOT);
  const [connected, setConnected] = useState<boolean>(false);
  const [mode, setMode] = useState<"daemon" | "preview">("preview");
  const [alerts, setAlerts] = useState<DaemonAlertItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const refreshSeqRef = useRef(0);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    if (!isTauriRuntime()) {
      setMode("preview");
      setConnected(false);
      return;
    }
    try {
      const [ipcMeta, snap] = await Promise.all([
        invoke<IpcMetadata>("get_ipc_metadata"),
        invoke<DaemonStateSnapshot>("get_snapshot"),
      ]);
      if (seq !== refreshSeqRef.current) return;
      setMeta(ipcMeta);
      setSnapshot(snap);
      setConnected(true);
      setMode("daemon");
      setError(null);
    } catch (err) {
      if (seq !== refreshSeqRef.current) return;
      setConnected(false);
      setMode("preview");
      setError(err instanceof Error ? err.message : String(err));
      try {
        const [ipcMeta, defaultCfg] = await Promise.all([
          invoke<IpcMetadata>("get_ipc_metadata"),
          invoke<AppConfig>("get_default_config"),
        ]);
        if (seq !== refreshSeqRef.current) return;
        setMeta(ipcMeta);
        setSnapshot((prev) => ({ ...prev, config: defaultCfg }));
      } catch {
        // Keep fallback state
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    if (!isTauriRuntime()) return;

    let active = true;
    const unlisteners: Array<() => void> = [];

    (async () => {
      const register = async <T,>(
        event: string,
        handler: (payload: T) => void
      ): Promise<boolean> => {
        const unlisten = await listen<T>(event, (ev) => {
          if (!active) return;
          handler(ev.payload);
        });
        if (!active) {
          unlisten();
          return false;
        }
        unlisteners.push(unlisten);
        return true;
      };

      if (
        !(await register<TelemetrySnapshot>("daemon://telemetry", (payload) => {
          setSnapshot((prev) => ({ ...prev, telemetry: payload }));
          setConnected(true);
          setMode("daemon");
        }))
      ) {
        return;
      }

      if (
        !(await register<StateChangedPayload>("daemon://state-changed", (payload) => {
          setSnapshot((prev) => ({
            ...prev,
            telemetry: {
              ...prev.telemetry,
              active_level: payload.current,
              last_transition_reason: payload.reason,
            },
          }));
        }))
      ) {
        return;
      }

      if (
        !(await register<AppConfig>("daemon://config-updated", (payload) => {
          setSnapshot((prev) => ({ ...prev, config: payload }));
        }))
      ) {
        return;
      }

      if (
        !(await register<SecurityAlertPayload>("daemon://alert", (payload) => {
          setAlerts((prev) => [
            { ...payload, id: Date.now() + Math.random() },
            ...prev.slice(0, 4),
          ]);
        }))
      ) {
        return;
      }

      await register<ConnectionStatusPayload>("daemon://connection", (payload) => {
        setConnected(payload.connected);
        if (payload.connected) {
          setMode("daemon");
          void refresh();
        } else {
          setMode("preview");
        }
      });
    })();

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [refresh]);

  const runMutation = useCallback(
    async (
      command: string,
      args: Record<string, unknown>,
      optimisticUpdate: (prev: DaemonStateSnapshot) => DaemonStateSnapshot
    ) => {
      let prevSnapshot: DaemonStateSnapshot | null = null;
      setSnapshot((prev) => {
        prevSnapshot = prev;
        return optimisticUpdate(prev);
      });
      if (!isTauriRuntime()) return;
      try {
        await invoke(command, args);
        setError(null);
        await refresh();
      } catch (err) {
        if (prevSnapshot) {
          const rollback = prevSnapshot;
          setSnapshot(rollback);
        }
        setError(err instanceof Error ? err.message : String(err));
        await refresh();
      }
    },
    [refresh]
  );

  const setSecurityMode = useCallback(
    (securityMode: SecurityMode) =>
      runMutation("set_security_mode", { mode: securityMode }, (prev) => ({
        ...prev,
        config: { ...prev.config, security_mode: securityMode },
        telemetry: {
          ...prev.telemetry,
          security_mode: securityMode,
          active_level:
            securityMode.kind === "manual_override"
              ? securityMode.level
              : prev.telemetry.active_level,
        },
      })),
    [runMutation]
  );

  const updateWifiConfig = useCallback(
    (wifi: WifiConfig) =>
      runMutation("update_wifi_config", { wifi }, (prev) => ({
        ...prev,
        config: { ...prev.config, wifi },
      })),
    [runMutation]
  );

  const updateEmConfig = useCallback(
    (em: EmShieldConfig) =>
      runMutation("update_em_config", { em }, (prev) => ({
        ...prev,
        config: { ...prev.config, em_shield: em },
      })),
    [runMutation]
  );

  const updateTrafficConfig = useCallback(
    (traffic: TrafficMorphConfig) =>
      runMutation("update_traffic_config", { traffic }, (prev) => ({
        ...prev,
        config: { ...prev.config, traffic_morph: traffic },
      })),
    [runMutation]
  );

  const importVpsWireGuardConfig = useCallback(
    async (confText: string) => {
      if (!isTauriRuntime()) {
        setError("WireGuard .conf import requires running the Tauri desktop app with daemon.");
        return;
      }
      try {
        await invoke("import_vps_wireguard_config", { confText });
        setError(null);
        await refresh();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [refresh]
  );

  const updateBluetoothConfig = useCallback(
    (bluetooth: BluetoothConfig) =>
      runMutation("update_bluetooth_config", { bluetooth }, (prev) => ({
        ...prev,
        config: { ...prev.config, bluetooth },
      })),
    [runMutation]
  );

  const triggerBluetoothPairing = useCallback(
    async (durationSecs = 60) => {
      if (!isTauriRuntime()) {
        setSnapshot((prev) => ({
          ...prev,
          telemetry: {
            ...prev.telemetry,
            bluetooth: {
              ...prev.telemetry.bluetooth,
              radio_state: "pairing_window_open",
              discoverable: true,
              connectable: true,
              pairing_window_remaining_secs: durationSecs,
            },
          },
        }));
        return;
      }
      try {
        await invoke("trigger_bluetooth_pairing", { durationSecs });
        setError(null);
        await refresh();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [refresh]
  );

  const updateWatchlist = useCallback(
    (rules: SensitiveAppRule[]) =>
      runMutation("update_watchlist", { rules }, (prev) => ({
        ...prev,
        config: { ...prev.config, sensitive_apps: rules },
      })),
    [runMutation]
  );

  const dismissAlert = useCallback((id: number) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  }, []);

  return {
    meta,
    snapshot,
    connected,
    mode,
    alerts,
    error,
    refresh,
    dismissAlert,
    setSecurityMode,
    updateWifiConfig,
    updateEmConfig,
    updateTrafficConfig,
    importVpsWireGuardConfig,
    updateBluetoothConfig,
    triggerBluetoothPairing,
    updateWatchlist,
  };
}
