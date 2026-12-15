import type {
  IpcMetadata,
  SecurityLevel,
  TelemetrySnapshot,
  TransitionReason,
} from "../types/ipc";
import type { DaemonAlertItem } from "../hooks/useDaemon";

interface Props {
  telemetry: TelemetrySnapshot;
  meta: IpcMetadata | null;
  connected: boolean;
  mode: "daemon" | "preview";
  alerts: DaemonAlertItem[];
  error: string | null;
  onDismissAlert: (id: number) => void;
  onRefresh: () => void;
}

function formatLevel(level: SecurityLevel): { label: string; badgeClass: string } {
  switch (level) {
    case "level0_dormant":
      return {
        label: "Level 0 · Dormant",
        badgeClass: "bg-slate-800 text-slate-200 border-slate-700",
      };
    case "level1_public_shield":
      return {
        label: "Level 1 · Public Shield",
        badgeClass: "bg-amber-500/15 text-amber-300 border-amber-500/40",
      };
    case "level2_phantom_mode":
      return {
        label: "Level 2 · Phantom Mode",
        badgeClass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      };
  }
}

function formatReason(reason: TransitionReason): string {
  switch (reason.kind) {
    case "manual_lock":
      return "Manual lock override";
    case "manual_hotkey":
      return "Hotkey override";
    case "trusted_network":
      return `Trusted Wi-Fi (${reason.ssid})`;
    case "untrusted_network":
      return reason.ssid ? `Untrusted Wi-Fi (${reason.ssid})` : "Untrusted Wi-Fi";
    case "sensitive_app_focused":
      return `Focused: ${reason.process_name}`;
    case "sensitive_app_unfocused":
      return "Sensitive app unfocused";
    case "startup_default":
      return "Startup default";
  }
}

function formatBand(band: TelemetrySnapshot["wifi"]["active_band"]): string {
  switch (band) {
    case "band2_4_ghz":
      return "2.4 GHz";
    case "band5_ghz":
      return "5 GHz";
    case "band6_ghz":
      return "6 GHz";
    case "unknown":
      return "Disconnected";
  }
}

export function TelemetryHeader({
  telemetry,
  meta,
  connected,
  mode,
  alerts,
  error,
  onDismissAlert,
  onRefresh,
}: Props) {
  const levelInfo = formatLevel(telemetry.active_level);

  return (
    <div className="flex flex-col gap-3">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-white">Noisy Crap</h1>
            <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300 border border-emerald-500/30">
              Zero-Silhouette Camouflage
            </span>
            <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium border ${levelInfo.badgeClass}`}>
              {levelInfo.label}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {formatReason(telemetry.last_transition_reason)} · Offline-First EM, RF &amp; Traffic Defense
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-1.5 text-xs flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                connected ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
            <span className="text-slate-300">
              {mode === "daemon" && connected
                ? `Daemon Live (${meta?.endpoint ?? "IPC"})`
                : "Daemon Offline — Local Preview"}
            </span>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 transition"
          >
            Refresh
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          IPC Notice: {error}
        </div>
      )}

      {alerts.map((alert) => (
        <div
          key={alert.id}
          className={`flex items-center justify-between gap-3 rounded-lg border px-3 py-2 text-xs ${
            alert.severity === "critical"
              ? "border-rose-500/50 bg-rose-500/15 text-rose-200"
              : alert.severity === "warning"
                ? "border-amber-500/50 bg-amber-500/15 text-amber-200"
                : "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"
          }`}
        >
          <span>
            <strong className="font-semibold">[{alert.code}]</strong> {alert.message}
          </span>
          <button
            type="button"
            onClick={() => onDismissAlert(alert.id)}
            className="text-slate-300 hover:text-white underline"
          >
            Dismiss
          </button>
        </div>
      ))}

      <section className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">AP RSSI / SSID</div>
          <div className="text-base font-mono font-semibold text-slate-100 mt-0.5 truncate">
            {telemetry.wifi.rssi_dbm !== null ? `${telemetry.wifi.rssi_dbm} dBm` : "-- dBm"}
          </div>
          <div className="text-[11px] text-slate-400 truncate">
            {telemetry.wifi.ssid ?? "Not associated"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">TX Power State</div>
          <div className="text-base font-mono font-semibold text-slate-100 mt-0.5">
            {telemetry.wifi.tx_power.exact_dbm !== null
              ? `${telemetry.wifi.tx_power.exact_dbm} dBm`
              : `${telemetry.wifi.tx_power.percent_estimate}%`}
          </div>
          <div className="text-[11px] text-slate-400">
            <span className="capitalize">
              {telemetry.wifi.tx_power.step.replace(/_/g, " ")}
            </span>
            {telemetry.wifi.tx_bitrate_mbps != null &&
              ` · ${Math.round(telemetry.wifi.tx_bitrate_mbps)} Mbps`}
            {telemetry.wifi.rts_cts_active && " · RTS/CTS"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">Active Band</div>
          <div className="text-base font-mono font-semibold text-cyan-300 mt-0.5">
            {formatBand(telemetry.wifi.active_band)}
          </div>
          <div className="text-[11px] text-slate-400">
            Cipher: {telemetry.wifi.encryption.toUpperCase()}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">EM / Traffic</div>
          <div className="text-base font-mono font-semibold text-slate-100 mt-0.5">
            {telemetry.em_shield.overlay_active ? "Shader ON" : "Shader OFF"}
          </div>
          <div className="text-[11px] text-slate-400">
            Chaff: {telemetry.traffic_morph.active ? `${telemetry.traffic_morph.chaff_kbps.toFixed(1)} kbps` : "Idle"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-xs text-slate-400">Daemon Overhead</div>
          <div className="text-base font-mono font-semibold text-emerald-300 mt-0.5">
            {telemetry.daemon_cpu_percent.toFixed(2)}% CPU
          </div>
          <div className="text-[11px] text-slate-400">
            RAM: {telemetry.daemon_ram_mb.toFixed(1)} MB
          </div>
        </div>
      </section>
    </div>
  );
}
