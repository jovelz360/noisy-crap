import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { AppConfig, IpcMetadata, SecurityLevel } from "./types/ipc";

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

const LEVELS: { id: SecurityLevel; label: string; desc: string }[] = [
  {
    id: "level0_dormant",
    label: "Level 0: Dormant",
    desc: "Probe suppression, BT auto-cloak, strict encryption checks (< 0.5% CPU)",
  },
  {
    id: "level1_public_shield",
    label: "Level 1: Public Shield",
    desc: "Dynamic RSSI TX power shrink, band lock, MAC randomization (~1% CPU)",
  },
  {
    id: "level2_phantom_mode",
    label: "Level 2: Phantom Mode",
    desc: "Soft TEMPEST shader, DRAM/L3 EMI masking, optional Traffic Morphing (< 10% CPU)",
  },
];

export function App() {
  const [meta, setMeta] = useState<IpcMetadata | null>(null);
  const [config, setConfig] = useState<AppConfig>(FALLBACK_CONFIG);
  const [selectedLevel, setSelectedLevel] = useState<SecurityLevel>("level0_dormant");
  const [autoContext, setAutoContext] = useState<boolean>(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [ipcMeta, defaultCfg] = await Promise.all([
          invoke<IpcMetadata>("get_ipc_metadata"),
          invoke<AppConfig>("get_default_config"),
        ]);
        if (!active) return;
        setMeta(ipcMeta);
        setConfig(defaultCfg);
        setAutoContext(defaultCfg.security_mode.kind === "auto_context");
        if (defaultCfg.security_mode.kind === "manual_override") {
          setSelectedLevel(defaultCfg.security_mode.level);
        }
      } catch {
        // Safe fallback when previewing outside Tauri WebView
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 flex flex-col gap-5">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-white">
              Noisy Crap
            </h1>
            <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300 border border-emerald-500/30">
              Zero-Silhouette Camouflage
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Stage 1.1 UI Shell · Offline-First EM, RF &amp; Traffic Defense
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-2 text-xs text-slate-300">
          <span className="text-slate-400">IPC Bridge:</span>{" "}
          <code className="text-cyan-300">
            {meta ? `${meta.endpoint} (v${meta.protocol_version})` : "Preview Mode (Stage 1.2 wires live pipe)"}
          </code>
        </div>
      </header>

      {/* Live Telemetry Bar */}
      <section className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">AP RSSI</div>
          <div className="text-lg font-mono font-semibold text-slate-100 mt-0.5">-- dBm</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">TX Power State</div>
          <div className="text-lg font-mono font-semibold text-slate-100 mt-0.5">Highest (100%)</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">Active Band</div>
          <div className="text-lg font-mono font-semibold text-cyan-300 mt-0.5">
            {config.wifi.band_preference === "dual_band"
              ? "2.4 + 5 GHz"
              : config.wifi.band_preference === "band5_ghz_only"
                ? "5 GHz Only"
                : "2.4 GHz Only"}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">Daemon Overhead</div>
          <div className="text-lg font-mono font-semibold text-emerald-300 mt-0.5">0.0% CPU · -- MB</div>
        </div>
      </section>

      {/* Security State Selector */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">
            Context-Aware Security State
          </h2>
          <button
            type="button"
            onClick={() => setAutoContext((v) => !v)}
            className={`px-3 py-1 rounded-md text-xs font-medium border transition ${
              autoContext
                ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
                : "bg-slate-800 border-slate-700 text-slate-300"
            }`}
          >
            Auto-Context: {autoContext ? "ON" : "MANUAL LOCK"}
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {LEVELS.map((lvl) => {
            const isSelected = selectedLevel === lvl.id;
            return (
              <button
                key={lvl.id}
                type="button"
                onClick={() => {
                  setAutoContext(false);
                  setSelectedLevel(lvl.id);
                }}
                className={`text-left rounded-lg p-3 border transition ${
                  isSelected
                    ? "bg-indigo-500/15 border-indigo-400 text-white"
                    : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
                }`}
              >
                <div className="text-sm font-semibold">{lvl.label}</div>
                <div className="text-xs text-slate-400 mt-1">{lvl.desc}</div>
              </button>
            );
          })}
        </div>
      </section>

      {/* 4 Pillar Summary Cards */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="text-sm font-semibold text-slate-200">Pillar 1 · EM Shielding (Anti-Van Eck)</h3>
          <ul className="mt-2 text-xs text-slate-400 space-y-1">
            <li>Soft TEMPEST LSB Dithering: {config.em_shield.lsb_dithering_enabled ? `${config.em_shield.lsb_dithering_bits}-bit enabled` : "Disabled"}</li>
            <li>Edge Softening Filter: {config.em_shield.edge_softening_enabled ? `${Math.round(config.em_shield.edge_softening_strength * 100)}%` : "Disabled"}</li>
            <li>DRAM / L3 Cache EMI Masking: {config.em_shield.bus_masking_enabled ? "Enabled" : "Optional (Off)"}</li>
          </ul>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="text-sm font-semibold text-slate-200">Pillar 2 · RF Footprint Manager</h3>
          <ul className="mt-2 text-xs text-slate-400 space-y-1">
            <li>Dynamic RSSI TX Shrink: {config.wifi.dynamic_tx_power ? `Enabled (floor ${config.wifi.rssi_floor_dbm} dBm)` : "Off"}</li>
            <li>Probe Suppression: {config.wifi.probe_suppression ? "Enabled" : "Off"}</li>
            <li>Per-Session MAC Randomization: {config.wifi.mac_randomization ? "Enabled" : "Off"}</li>
          </ul>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="text-sm font-semibold text-slate-200">Pillar 2 · Bluetooth Zero-Leakage Guard</h3>
          <ul className="mt-2 text-xs text-slate-400 space-y-1">
            <li>Auto-Cloak (Non-Discoverable): {config.bluetooth.auto_cloak ? "Enforced" : "Off"}</li>
            <li>LE Secure Connections Only: {config.bluetooth.enforce_le_secure_connections ? "Enforced" : "Off"}</li>
            <li>Idle Radio Sleep Timeout: {config.bluetooth.idle_timeout_secs}s</li>
          </ul>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="text-sm font-semibold text-slate-200">Pillar 3 · Optional Traffic Morphing</h3>
          <ul className="mt-2 text-xs text-slate-400 space-y-1">
            <li>Engine State: {config.traffic_morph.enabled ? "Armed" : "Off (Optional)"}</li>
            <li>Mode: {config.traffic_morph.mode === "vps_wire_guard" ? "Mode A — VPS WireGuard Chaffing" : "Mode B — Serverless Fallback"}</li>
            <li>Bandwidth Cap: {config.traffic_morph.bandwidth_cap_kbps} kbps · Watchlist Rules: {config.sensitive_apps.length}</li>
          </ul>
        </div>
      </section>
    </div>
  );
}

export default App;
