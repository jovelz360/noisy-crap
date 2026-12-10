import { useState } from "react";
import type { SensitiveAppRule } from "../types/ipc";

interface Props {
  rules: SensitiveAppRule[];
  onUpdate: (next: SensitiveAppRule[]) => void;
}

export function WatchlistPanel({ rules, onUpdate }: Props) {
  const [procName, setProcName] = useState("");
  const [titleContains, setTitleContains] = useState("");

  const addRule = () => {
    const p = procName.trim();
    const t = titleContains.trim();
    if (!p && !t) return;
    const rule: SensitiveAppRule = {
      id: `rule-${Date.now()}`,
      process_name: p || null,
      title_contains: t || null,
      enabled: true,
    };
    onUpdate([...rules, rule]);
    setProcName("");
    setTitleContains("");
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-3">
      <div>
        <h3 className="text-sm font-semibold text-slate-100">
          Sensitive App Watchlist (Auto-Level 2 Triggers)
        </h3>
        <p className="text-xs text-slate-400 mt-0.5">
          Focusing any enabled executable or window title promotes Auto-Context mode to Phantom Mode.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
        <input
          type="text"
          value={procName}
          onChange={(e) => setProcName(e.target.value)}
          placeholder="Process (e.g. keepassxc.exe)"
          className="sm:col-span-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <input
          type="text"
          value={titleContains}
          onChange={(e) => setTitleContains(e.target.value)}
          placeholder="Title contains (optional)"
          className="sm:col-span-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <button
          type="button"
          onClick={addRule}
          className="rounded-lg border border-indigo-500/40 bg-indigo-500/20 px-3 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-500/30"
        >
          Add Rule
        </button>
      </div>

      <div className="flex flex-col gap-1.5 max-h-48 overflow-y-auto">
        {rules.length === 0 ? (
          <div className="text-xs text-slate-500 py-2">No watchlist rules configured.</div>
        ) : (
          rules.map((rule) => (
            <div
              key={rule.id}
              className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
            >
              <label className="flex items-center gap-2.5 cursor-pointer min-w-0">
                <input
                  type="checkbox"
                  checked={rule.enabled}
                  onChange={(e) =>
                    onUpdate(
                      rules.map((r) =>
                        r.id === rule.id ? { ...r, enabled: e.target.checked } : r
                      )
                    )
                  }
                  className="accent-indigo-400"
                />
                <span className="font-mono text-slate-200 truncate">
                  {rule.process_name ?? "*"}
                </span>
                {rule.title_contains && (
                  <span className="text-slate-400 truncate">
                    title ~ &ldquo;{rule.title_contains}&rdquo;
                  </span>
                )}
              </label>
              <button
                type="button"
                onClick={() => onUpdate(rules.filter((r) => r.id !== rule.id))}
                className="text-slate-400 hover:text-rose-300 text-xs"
              >
                Remove
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
