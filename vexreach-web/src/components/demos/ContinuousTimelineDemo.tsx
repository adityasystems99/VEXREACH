"use client";

import { GitCommitHorizontal, RefreshCw } from "lucide-react";
import { useRef, useState } from "react";
import { SIMULATED_CONTINUOUS_EVENTS } from "@/config/simulations";

const TRIGGER_STYLES: Record<string, string> = {
  advisory_drift: "text-signal-red",
  source_snapshot_drift: "text-signal-blue",
  deployment_config_drift: "text-signal-amber",
  sbom_dependency_drift: "text-emerald-300",
};

export function ContinuousTimelineDemo() {
  const [selectedId, setSelectedId] = useState(SIMULATED_CONTINUOUS_EVENTS[0].id);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const current =
    SIMULATED_CONTINUOUS_EVENTS.find((e) => e.id === selectedId) ??
    SIMULATED_CONTINUOUS_EVENTS[0];

  return (
    <div className="border border-slate-800 bg-navy-950/85 p-5 sm:p-7">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-signal-blue">
            Demo C // Continuous Evidence Intelligence
          </span>
          <h3 className="mt-1 font-serif text-2xl text-signal-ice">
            Selective Engine Reassessment Across Software Drift
          </h3>
        </div>
        <span className="border border-signal-amber/40 bg-signal-amber/10 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-amber-200">
          Simulated Event Stream
        </span>
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Timeline nodes */}
        <div className="space-y-2.5 lg:col-span-5">
          {SIMULATED_CONTINUOUS_EVENTS.map((evt, idx) => {
            const active = evt.id === current.id;
            return (
              <button
                key={evt.id}
                ref={(el) => {
                  itemRefs.current[idx] = el;
                }}
                type="button"
                aria-pressed={active}
                onClick={() => setSelectedId(evt.id)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    const next = (idx + 1) % SIMULATED_CONTINUOUS_EVENTS.length;
                    setSelectedId(SIMULATED_CONTINUOUS_EVENTS[next].id);
                    itemRefs.current[next]?.focus();
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    const prev =
                      (idx - 1 + SIMULATED_CONTINUOUS_EVENTS.length) %
                      SIMULATED_CONTINUOUS_EVENTS.length;
                    setSelectedId(SIMULATED_CONTINUOUS_EVENTS[prev].id);
                    itemRefs.current[prev]?.focus();
                  }
                }}
                className={`w-full border p-3.5 text-left transition ${active
                    ? "border-signal-blue bg-signal-blue/10"
                    : "border-slate-800 bg-graphite hover:border-slate-600"
                  }`}
              >
                <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
                  <span className="text-signal-blue">{evt.timestamp}</span>
                  <span className="text-slate-400">{evt.vexRevision}</span>
                </div>
                <div className="mt-1 text-sm font-medium text-signal-ice">{evt.title}</div>
                <div
                  className={`mt-1 font-mono text-[10px] ${TRIGGER_STYLES[evt.triggerType] ?? "text-slate-400"
                    }`}
                >
                  trigger: {evt.triggerType}
                </div>
              </button>
            );
          })}
        </div>

        {/* Selected trigger reassessment inspector */}
        <div className="flex flex-col justify-between border border-slate-800 bg-graphite p-5 lg:col-span-7">
          <div>
            <div
              className={`flex items-center gap-2 font-mono text-xs ${TRIGGER_STYLES[current.triggerType] ?? "text-signal-blue"
                }`}
            >
              <GitCommitHorizontal className="h-4 w-4" />
              <span>{current.triggerType}</span>
            </div>
            <h4 className="mt-2 font-serif text-2xl text-signal-ice">{current.title}</h4>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">{current.summary}</p>

            <div className="mt-6">
              <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                <RefreshCw className="h-3 w-3 text-signal-blue" />
                <span>Targeted Engines Scheduled for Re-Evaluation</span>
              </div>
              <div className="mt-2.5 flex flex-wrap gap-2">
                {current.enginesToRerun.map((eng) => (
                  <span
                    key={eng}
                    className="border border-signal-blue/40 bg-signal-blue/10 px-2.5 py-1 font-mono text-[11px] text-signal-ice"
                  >
                    {eng}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-3 border-t border-slate-800 pt-4 font-mono text-xs sm:grid-cols-2">
            <div className="border border-slate-800 bg-navy-950 p-3">
              <div className="text-[10px] uppercase text-slate-400">Previous OpenVEX</div>
              <div className="mt-1 text-slate-300">{current.previousVexState}</div>
            </div>
            <div className="border border-slate-800 bg-navy-950 p-3">
              <div className="text-[10px] uppercase text-slate-400">Updated Decision</div>
              <div className="mt-1 text-signal-blue">{current.updatedVexState}</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
