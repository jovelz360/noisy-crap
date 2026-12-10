import { useState } from "react";
import type {
  DecoyScope,
  TrafficMorphConfig,
  TrafficMorphMode,
  TrafficMorphStatus,
} from "../types/ipc";

interface Props {
  config: TrafficMorphConfig;
  status: TrafficMorphStatus;
  onUpdate: (next: TrafficMorphConfig) => void;
  onImportWireGuard: (confText: string) => Promise<void>;
}

const DECOY_SCOPES: { id: DecoyScope; label: string }[] = [
  { id: "lan_dummy_bursts", label: "LAN Dummy Bursts" },
  { id: "cover_https_dns", label: "Cover HTTPS / DNS" },
  { id: "both", label: "Both" },
];

export function TrafficMorphPanel({
  config,
  status,
  onUpdate,
  onImportWireGuard,
}: Props) {
  const [confInput, setConfInput] = useState("");
  const [importing, setImporting] = useState(false);

  const setMode = (mode: TrafficMorphMode) => onUpdate({ ...config, mode });

  const handleImport = async () => {
    const trimmed = confInput.trim();
    if (!trimmed) return;
    setImporting(true);
    try {
      await onImportWireGuard(trimmed);
      setConfInput("");
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-4">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Pillar 3 · Optional Traffic Morphing &amp; Chaffing
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Flatten encrypted packet sizes and burst timing during Level 2 Phantom Mode.
          </p>
        </div>
        <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
          <input
            type="checkbox"
            checked={config.enabled}
            onChange={(e) => onUpdate({ ...config, enabled: e.target.checked })}
            className="accent-emerald-400"
          />
          <span className={config.enabled ? "text-emerald-300" : "text-slate-400"}>
            {config.enabled ? "Enabled" : "Off (Optional)"}
          </span>
        </label>
      </div>

      <div className="grid grid-cols-2 gap-2">
        <button
          type="button"
          onClick={() => setMode("vps_wire_guard")}
          className={`rounded-lg px-3 py-2 text-xs font-medium border text-left transition ${
            config.mode === "vps_wire_guard"
              ? "bg-emerald-500/15 border-emerald-400 text-emerald-200"
              : "bg-slate-950/60 border-slate-800 text-slate-300"
          }`}
        >
          <div className="font-semibold">Mode A · VPS WireGuard</div>
          <div className="text-[11px] text-slate-400">Fixed buckets + synchronized chaff</div>
        </button>
        <button
          type="button"
          onClick={() => setMode("serverless_fallback")}
          className={`rounded-lg px-3 py-2 text-xs font-medium border text-left transition ${
            config.mode === "serverless_fallback"
              ? "bg-emerald-500/15 border-emerald-400 text-emerald-200"
              : "bg-slate-950/60 border-slate-800 text-slate-300"
          }`}
        >
          <div className="font-semibold">Mode B · No-VPS Fallback</div>
          <div className="text-[11px] text-slate-400">TLS record padding &amp; decoy noise</div>
        </button>
      </div>

      {config.mode === "vps_wire_guard" ? (
        <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 flex flex-col gap-2.5 text-xs">
          {config.vps_peer ? (
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-emerald-200 space-y-0.5">
              <div className="font-semibold">
                VPS Peer Configured {status.tunnel_connected ? "(Connected)" : "(Standby)"}
              </div>
              <div className="font-mono text-[11px]">Endpoint: {config.vps_peer.endpoint}</div>
              <div className="font-mono text-[11px]">
                Client: {config.vps_peer.client_address_cidr} · Buckets:{" "}
                {config.vps_peer.bucket_sizes.join(" / ")} B
              </div>
            </div>
          ) : (
            <div className="text-slate-400">
              No VPS peer configured yet. Paste a WireGuard <code>.conf</code> below (private key stays inside the daemon).
            </div>
          )}

          <textarea
            rows={4}
            value={confInput}
            onChange={(e) => setConfInput(e.target.value)}
            placeholder={"[Interface]\nPrivateKey = ...\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = vps.example.com:51820"}
            className="w-full rounded-lg border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-emerald-500 focus:outline-none"
          />
          <div className="flex items-center justify-between gap-2">
            <input
              type="file"
              accept=".conf,.txt"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                void file.text().then((txt) => setConfInput(txt));
              }}
              className="text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
            />
            <button
              type="button"
              disabled={importing || !confInput.trim()}
              onClick={() => void handleImport()}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/20 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-40"
            >
              {importing ? "Importing..." : "Import WireGuard .conf"}
            </button>
          </div>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 flex flex-col gap-2.5 text-xs">
          <label className="flex items-center justify-between cursor-pointer">
            <span>TLS Record Padding (obscure payload lengths)</span>
            <input
              type="checkbox"
              checked={config.serverless.tls_record_padding}
              onChange={(e) =>
                onUpdate({
                  ...config,
                  serverless: {
                    ...config.serverless,
                    tls_record_padding: e.target.checked,
                  },
                })
              }
              className="accent-emerald-400"
            />
          </label>
          <label className="flex items-center justify-between cursor-pointer">
            <span>Local Decoy Noise (asynchronous burst masking)</span>
            <input
              type="checkbox"
              checked={config.serverless.local_decoy_noise}
              onChange={(e) =>
                onUpdate({
                  ...config,
                  serverless: {
                    ...config.serverless,
                    local_decoy_noise: e.target.checked,
                  },
                })
              }
              className="accent-emerald-400"
            />
          </label>
          <div className="grid grid-cols-3 gap-1.5 pt-1">
            {DECOY_SCOPES.map((scope) => (
              <button
                key={scope.id}
                type="button"
                onClick={() =>
                  onUpdate({
                    ...config,
                    serverless: { ...config.serverless, decoy_scope: scope.id },
                  })
                }
                className={`rounded px-2 py-1 text-[11px] border ${
                  config.serverless.decoy_scope === scope.id
                    ? "bg-emerald-500/20 border-emerald-400 text-emerald-200"
                    : "bg-slate-900 border-slate-800 text-slate-400"
                }`}
              >
                {scope.label}
              </button>
            ))}
          </div>
        </div>
      )}

      <div>
        <div className="flex items-center justify-between text-xs mb-1">
          <span className="text-slate-300">Chaff / Decoy Bandwidth Cap</span>
          <span className="font-mono text-emerald-300">{config.bandwidth_cap_kbps} kbps</span>
        </div>
        <input
          type="range"
          min={64}
          max={2048}
          step={64}
          value={config.bandwidth_cap_kbps}
          onChange={(e) =>
            onUpdate({ ...config, bandwidth_cap_kbps: Number(e.target.value) })
          }
          className="w-full accent-emerald-400"
        />
      </div>
    </div>
  );
}
