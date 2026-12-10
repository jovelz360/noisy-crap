import { useState } from "react";
import type { WifiBandPreference, WifiConfig } from "../types/ipc";

interface Props {
  config: WifiConfig;
  onUpdate: (next: WifiConfig) => void;
}

const BANDS: { id: WifiBandPreference; label: string }[] = [
  { id: "band2_4_ghz_only", label: "2.4 GHz Only" },
  { id: "band5_ghz_only", label: "5 GHz Only" },
  { id: "dual_band", label: "2.4 + 5 GHz" },
];

export function WifiControlPanel({ config, onUpdate }: Props) {
  const [newSsid, setNewSsid] = useState("");

  const addTrusted = () => {
    const trimmed = newSsid.trim();
    if (!trimmed) return;
    if (config.trusted_ssids.some((s) => s.toLowerCase() === trimmed.toLowerCase())) {
      setNewSsid("");
      return;
    }
    onUpdate({
      ...config,
      trusted_ssids: [...config.trusted_ssids, trimmed],
    });
    setNewSsid("");
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-4">
      <div>
        <h3 className="text-sm font-semibold text-slate-100">
          Pillar 2 · Wi-Fi RF Footprint Manager
        </h3>
        <p className="text-xs text-slate-400 mt-0.5">
          Control frequency bands, RSSI-guided TX power shrink, and probe/MAC privacy.
        </p>
      </div>

      <div>
        <div className="text-xs font-medium text-slate-300 mb-2">Frequency Band Lock</div>
        <div className="grid grid-cols-3 gap-2">
          {BANDS.map((band) => (
            <button
              key={band.id}
              type="button"
              onClick={() => onUpdate({ ...config, band_preference: band.id })}
              className={`rounded-lg px-2.5 py-2 text-xs font-medium border transition ${
                config.band_preference === band.id
                  ? "bg-cyan-500/20 border-cyan-400 text-cyan-200"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
              }`}
            >
              {band.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>Dynamic TX Shrink</span>
          <input
            type="checkbox"
            checked={config.dynamic_tx_power}
            onChange={(e) => onUpdate({ ...config, dynamic_tx_power: e.target.checked })}
            className="accent-cyan-400"
          />
        </label>
        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>Probe Suppression</span>
          <input
            type="checkbox"
            checked={config.probe_suppression}
            onChange={(e) => onUpdate({ ...config, probe_suppression: e.target.checked })}
            className="accent-cyan-400"
          />
        </label>
        <label className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2 cursor-pointer">
          <span>MAC Randomization</span>
          <input
            type="checkbox"
            checked={config.mac_randomization}
            onChange={(e) => onUpdate({ ...config, mac_randomization: e.target.checked })}
            className="accent-cyan-400"
          />
        </label>
      </div>

      <div>
        <div className="flex items-center justify-between text-xs mb-1">
          <span className="text-slate-300">RSSI Stability Floor</span>
          <span className="font-mono text-cyan-300">{config.rssi_floor_dbm} dBm</span>
        </div>
        <input
          type="range"
          min={-85}
          max={-50}
          step={1}
          value={config.rssi_floor_dbm}
          onChange={(e) => onUpdate({ ...config, rssi_floor_dbm: Number(e.target.value) })}
          className="w-full accent-cyan-400"
        />
      </div>

      <div>
        <div className="text-xs font-medium text-slate-300 mb-1.5">
          Trusted SSIDs (Stay in Level 0 Dormant)
        </div>
        <div className="flex gap-2">
          <input
            type="text"
            value={newSsid}
            onChange={(e) => setNewSsid(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") addTrusted();
            }}
            placeholder="Add home/office SSID..."
            className="flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={addTrusted}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-100 hover:bg-slate-700"
          >
            Add
          </button>
        </div>
        {config.trusted_ssids.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mt-2">
            {config.trusted_ssids.map((ssid) => (
              <span
                key={ssid}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-xs text-slate-200"
              >
                {ssid}
                <button
                  type="button"
                  onClick={() =>
                    onUpdate({
                      ...config,
                      trusted_ssids: config.trusted_ssids.filter((s) => s !== ssid),
                    })
                  }
                  className="text-slate-400 hover:text-rose-300"
                >
                  ×
                </button>
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
