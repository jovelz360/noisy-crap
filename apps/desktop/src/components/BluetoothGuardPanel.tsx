import type { BluetoothConfig, BluetoothStatus } from "../types/ipc";

interface Props {
  config: BluetoothConfig;
  status: BluetoothStatus;
  onUpdate: (next: BluetoothConfig) => void;
  onTriggerPairing: (durationSecs: number) => void;
}

const TIMEOUT_OPTIONS = [60, 180, 300, 600];

export function BluetoothGuardPanel({
  config,
  status,
  onUpdate,
  onTriggerPairing,
}: Props) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-3">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Pillar 2 · Bluetooth Zero-Leakage Guard
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Enforce non-discoverable cloak, LE Secure Connections, and idle radio sleep.
          </p>
        </div>
        <span className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-[11px] text-slate-200 capitalize">
          {status.radio_state.replace(/_/g, " ")}
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2 text-xs">
        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>Auto-Cloak (Non-Discoverable / Non-Connectable)</span>
          <input
            type="checkbox"
            checked={config.auto_cloak}
            onChange={(e) => onUpdate({ ...config, auto_cloak: e.target.checked })}
            className="accent-cyan-400"
          />
        </label>

        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>Enforce LE Secure Connections (KNOB Mitigation)</span>
          <input
            type="checkbox"
            checked={config.enforce_le_secure_connections}
            onChange={(e) =>
              onUpdate({
                ...config,
                enforce_le_secure_connections: e.target.checked,
              })
            }
            className="accent-cyan-400"
          />
        </label>

        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>Auto-Sleep Idle Bluetooth Radio</span>
          <input
            type="checkbox"
            checked={config.auto_sleep_idle}
            onChange={(e) =>
              onUpdate({ ...config, auto_sleep_idle: e.target.checked })
            }
            className="accent-cyan-400"
          />
        </label>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="flex items-center gap-2 text-xs">
          <span className="text-slate-400">Idle Timeout:</span>
          <select
            value={config.idle_timeout_secs}
            onChange={(e) =>
              onUpdate({ ...config, idle_timeout_secs: Number(e.target.value) })
            }
            className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
          >
            {TIMEOUT_OPTIONS.map((secs) => (
              <option key={secs} value={secs}>
                {secs}s ({Math.round(secs / 60)}m)
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => onTriggerPairing(60)}
          className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
        >
          {status.pairing_window_remaining_secs
            ? `Pairing Open (${status.pairing_window_remaining_secs}s)`
            : "Allow Pairing (60s)"}
        </button>
      </div>
    </div>
  );
}
