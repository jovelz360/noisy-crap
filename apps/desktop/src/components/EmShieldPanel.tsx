import type { EmShieldConfig, EmShieldStatus, OverlayTargetMode } from "../types/ipc";

interface Props {
  config: EmShieldConfig;
  status: EmShieldStatus;
  onUpdate: (next: EmShieldConfig) => void;
}

export function EmShieldPanel({ config, status, onUpdate }: Props) {
  const setTargetMode = (target_mode: OverlayTargetMode) =>
    onUpdate({ ...config, target_mode });

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-4">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Pillar 1 · EM Shielding Engine (Anti-Van Eck)
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Soft TEMPEST GPU dithering + edge low-pass + Reverse-AirHopper DRAM/L3 noise floor.
          </p>
        </div>
        <span
          className={`rounded-full px-2 py-0.5 text-[11px] font-medium border ${
            status.overlay_active
              ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
              : "bg-slate-800 text-slate-400 border-slate-700"
          }`}
        >
          {status.overlay_active ? `Active (${status.overlay_fps.toFixed(0)} FPS)` : "Standby"}
        </span>
      </div>

      <div>
        <div className="text-xs font-medium text-slate-300 mb-1.5">Overlay Scope</div>
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => setTargetMode("active_sensitive_window")}
            className={`rounded-lg px-2.5 py-2 text-xs font-medium border transition ${
              config.target_mode === "active_sensitive_window"
                ? "bg-indigo-500/20 border-indigo-400 text-indigo-200"
                : "bg-slate-950/60 border-slate-800 text-slate-300"
            }`}
          >
            Sensitive Window Only
          </button>
          <button
            type="button"
            onClick={() => setTargetMode("full_display")}
            className={`rounded-lg px-2.5 py-2 text-xs font-medium border transition ${
              config.target_mode === "full_display"
                ? "bg-indigo-500/20 border-indigo-400 text-indigo-200"
                : "bg-slate-950/60 border-slate-800 text-slate-300"
            }`}
          >
            Full Display
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 flex flex-col gap-2">
        <div className="flex items-center justify-between text-xs">
          <label className="flex items-center gap-2 font-medium text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={config.lsb_dithering_enabled}
              onChange={(e) =>
                onUpdate({ ...config, lsb_dithering_enabled: e.target.checked })
              }
              className="accent-indigo-400"
            />
            Temporal LSB Dithering
          </label>
          <div className="flex items-center gap-1.5">
            {[1, 2].map((bits) => (
              <button
                key={bits}
                type="button"
                onClick={() => onUpdate({ ...config, lsb_dithering_bits: bits })}
                className={`px-2 py-0.5 rounded text-[11px] border ${
                  config.lsb_dithering_bits === bits
                    ? "bg-indigo-500/25 border-indigo-400 text-indigo-200"
                    : "bg-slate-900 border-slate-700 text-slate-400"
                }`}
              >
                {bits}-bit
              </button>
            ))}
          </div>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <span className="text-slate-400 w-16">Intensity</span>
          <input
            type="range"
            min={0}
            max={100}
            value={Math.round(config.lsb_intensity * 100)}
            onChange={(e) =>
              onUpdate({ ...config, lsb_intensity: Number(e.target.value) / 100 })
            }
            className="flex-1 accent-indigo-400"
          />
          <span className="font-mono text-slate-200 w-10 text-right">
            {Math.round(config.lsb_intensity * 100)}%
          </span>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 flex flex-col gap-2">
        <label className="flex items-center gap-2 text-xs font-medium text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={config.edge_softening_enabled}
            onChange={(e) =>
              onUpdate({ ...config, edge_softening_enabled: e.target.checked })
            }
            className="accent-indigo-400"
          />
          Edge Softening Low-Pass Filter (Attenuates VHF/UHF Harmonics)
        </label>
        <div className="flex items-center gap-3 text-xs">
          <span className="text-slate-400 w-16">Strength</span>
          <input
            type="range"
            min={0}
            max={100}
            value={Math.round(config.edge_softening_strength * 100)}
            onChange={(e) =>
              onUpdate({
                ...config,
                edge_softening_strength: Number(e.target.value) / 100,
              })
            }
            className="flex-1 accent-indigo-400"
          />
          <span className="font-mono text-slate-200 w-10 text-right">
            {Math.round(config.edge_softening_strength * 100)}%
          </span>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 flex flex-col gap-2">
        <label className="flex items-center gap-2 text-xs font-medium text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={config.bus_masking_enabled}
            onChange={(e) =>
              onUpdate({ ...config, bus_masking_enabled: e.target.checked })
            }
            className="accent-indigo-400"
          />
          Reverse-AirHopper DRAM / L3 Cache EMI Masking (Optional)
        </label>
        <div className="flex items-center gap-3 text-xs">
          <span className="text-slate-400 w-16">Duty</span>
          <input
            type="range"
            min={5}
            max={100}
            value={Math.round(config.bus_masking_intensity * 100)}
            onChange={(e) =>
              onUpdate({
                ...config,
                bus_masking_intensity: Number(e.target.value) / 100,
              })
            }
            className="flex-1 accent-indigo-400"
          />
          <span className="font-mono text-slate-200 w-10 text-right">
            {Math.round(config.bus_masking_intensity * 100)}%
          </span>
        </div>
      </div>
    </div>
  );
}
