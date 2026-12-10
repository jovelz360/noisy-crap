import type { ActiveWindowInfo, SecurityLevel, SecurityMode } from "../types/ipc";

interface Props {
  securityMode: SecurityMode;
  activeLevel: SecurityLevel;
  focusedWindow: ActiveWindowInfo | null;
  onChangeMode: (mode: SecurityMode) => void;
}

const LEVELS: { id: SecurityLevel; title: string; desc: string }[] = [
  {
    id: "level0_dormant",
    title: "Level 0: Dormant",
    desc: "Probe suppression, BT auto-cloak, strict encryption checks (< 0.5% CPU)",
  },
  {
    id: "level1_public_shield",
    title: "Level 1: Public Shield",
    desc: "Dynamic RSSI TX power shrink, band lock, MAC randomization (~1% CPU)",
  },
  {
    id: "level2_phantom_mode",
    title: "Level 2: Phantom Mode",
    desc: "Soft TEMPEST shader, DRAM/L3 EMI masking, optional Traffic Morphing (< 10% CPU)",
  },
];

export function SecurityStatePanel({
  securityMode,
  activeLevel,
  focusedWindow,
  onChangeMode,
}: Props) {
  const isAuto = securityMode.kind === "auto_context";

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-200 uppercase tracking-wider">
            Context-Aware Security State
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Foreground Window:{" "}
            <code className="text-cyan-300">
              {focusedWindow
                ? `${focusedWindow.process_name} — ${focusedWindow.window_title || "(untitled)"}`
                : "None detected"}
            </code>
          </p>
        </div>
        <button
          type="button"
          onClick={() =>
            onChangeMode(
              isAuto
                ? { kind: "manual_override", level: activeLevel }
                : { kind: "auto_context" }
            )
          }
          className={`px-3 py-1.5 rounded-md text-xs font-medium border transition ${
            isAuto
              ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
              : "bg-slate-800 border-slate-700 text-slate-300 hover:border-slate-600"
          }`}
        >
          Auto-Context: {isAuto ? "ON" : "MANUAL LOCK"}
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {LEVELS.map((lvl) => {
          const selected = activeLevel === lvl.id;
          return (
            <button
              key={lvl.id}
              type="button"
              onClick={() => onChangeMode({ kind: "manual_override", level: lvl.id })}
              className={`text-left rounded-lg p-3 border transition ${
                selected
                  ? "bg-indigo-500/15 border-indigo-400 text-white"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">{lvl.title}</span>
                {selected && (
                  <span className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-indigo-500/30 text-indigo-200">
                    Active
                  </span>
                )}
              </div>
              <div className="text-xs text-slate-400 mt-1">{lvl.desc}</div>
            </button>
          );
        })}
      </div>
    </section>
  );
}
