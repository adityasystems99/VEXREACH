"use client";

import { ArrowRight, FlaskConical, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { SIMULATED_UPGRADES } from "@/config/simulations";

export function WhatIfSimulatorDemo() {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const sim = SIMULATED_UPGRADES[selectedIdx];
  const resolved = sim.osvOutcome === "resolved_in_advisory_ranges";

  return (
    <div className="border border-slate-800 bg-navy-950/85 p-5 sm:p-7">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-signal-blue">
            Demo B // What-if Security Simulator
          </span>
          <h3 className="mt-1 font-serif text-2xl text-signal-ice">
            Pre-Upgrade Graph Delta &amp; Compatibility Gate
          </h3>
        </div>
        <span className="border border-signal-amber/40 bg-signal-amber/10 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-amber-200">
          Advisory Projection · Pending Isolated Tests
        </span>
      </div>

      {/* Candidate upgrade selector */}
      <div className="mt-5 flex flex-wrap gap-3">
        {SIMULATED_UPGRADES.map((opt, idx) => (
          <button
            key={opt.id}
            type="button"
            onClick={() => setSelectedIdx(idx)}
            className={`border px-4 py-2.5 text-left font-mono text-xs transition ${selectedIdx === idx
                ? "border-signal-blue bg-signal-blue/10 text-signal-ice"
                : "border-slate-800 bg-graphite text-slate-300 hover:border-slate-600"
              }`}
          >
            <div className="text-signal-blue">
              {opt.packageName}: {opt.currentVersion} -&gt; {opt.proposedVersion}
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400">{opt.cveId}</div>
          </button>
        ))}
      </div>

      {/* Before & After Comparison */}
      <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="border border-slate-800 bg-graphite p-4">
          <div className="font-mono text-[10px] uppercase tracking-wider text-signal-red">
            Before Upgrade // {sim.packageName}@{sim.currentVersion}
          </div>
          <svg viewBox="0 0 380 120" className="mt-3 w-full" aria-hidden="true">
            <line x1="64" y1="60" x2="180" y2="60" stroke="#38BDF8" strokeWidth="1.8" />
            <line x1="180" y1="60" x2="306" y2="60" stroke="#EF4444" strokeWidth="1.8" />
            <circle cx="64" cy="60" r="16" fill="#0A111F" stroke="#38BDF8" />
            <text x="64" y="92" textAnchor="middle" fill="#CBD5E1" fontSize="9.5" fontFamily="monospace">{sim.callerLabel}</text>
            <circle cx="180" cy="60" r="16" fill="#0A111F" stroke="#94A3B8" />
            <text x="180" y="92" textAnchor="middle" fill="#CBD5E1" fontSize="9.5" fontFamily="monospace">{sim.targetLabel}</text>
            <circle cx="306" cy="60" r="18" fill="#0A111F" stroke="#EF4444" strokeWidth="1.8" />
            <text x="306" y="64" textAnchor="middle" fill="#EF4444" fontSize="9" fontFamily="monospace">AFFECTED</text>
          </svg>
        </div>

        <div className="border border-slate-800 bg-graphite p-4">
          <div
            className={`font-mono text-[10px] uppercase tracking-wider ${resolved ? "text-signal-emerald" : "text-signal-red"
              }`}
          >
            Projected After // {sim.packageName}@{sim.proposedVersion}
          </div>
          <svg viewBox="0 0 380 120" className="mt-3 w-full" aria-hidden="true">
            <line x1="64" y1="60" x2="180" y2="60" stroke="#38BDF8" strokeWidth="1.8" />
            <line
              x1="180"
              y1="60"
              x2="306"
              y2="60"
              stroke={resolved ? "#10B981" : "#EF4444"}
              strokeWidth="1.8"
              strokeDasharray={resolved ? "4 3" : undefined}
            />
            <circle cx="64" cy="60" r="16" fill="#0A111F" stroke="#38BDF8" />
            <text x="64" y="92" textAnchor="middle" fill="#CBD5E1" fontSize="9.5" fontFamily="monospace">{sim.callerLabel}</text>
            <circle cx="180" cy="60" r="16" fill="#0A111F" stroke={resolved ? "#10B981" : "#94A3B8"} />
            <text x="180" y="92" textAnchor="middle" fill="#CBD5E1" fontSize="9.5" fontFamily="monospace">{sim.targetLabel}</text>
            <circle
              cx="306"
              cy="60"
              r="18"
              fill="#0A111F"
              stroke={resolved ? "#10B981" : "#EF4444"}
              strokeWidth="1.8"
            />
            <text
              x="306"
              y="64"
              textAnchor="middle"
              fill={resolved ? "#34D399" : "#EF4444"}
              fontSize="9"
              fontFamily="monospace"
            >
              {resolved ? "FIXED*" : "AFFECTED"}
            </text>
          </svg>
        </div>
      </div>

      {/* Compatibility, Impacted Call Sites & Uncertainty */}
      <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="border border-slate-800 bg-graphite p-4">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-signal-blue">
            <FlaskConical className="h-3.5 w-3.5" />
            <span>Range Evaluation &amp; Test Gate Results (Simulated)</span>
          </div>
          <div className="mt-3 space-y-2.5">
            {sim.compatibilityChecks.map((chk) => (
              <div key={chk.check} className="border border-slate-800/80 p-3 text-xs">
                <div className="flex items-center justify-between gap-2 font-mono">
                  <span className="text-signal-ice">{chk.check}</span>
                  <span
                    className={
                      chk.result === "static_signature_preserved"
                        ? "text-emerald-300"
                        : "text-amber-300"
                    }
                  >
                    {chk.result}
                  </span>
                </div>
                <p className="mt-1 text-slate-400">{chk.detail}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-4 border border-slate-800 bg-graphite p-4">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Potentially Impacted Call Sites
            </div>
            <ul className="mt-2 space-y-1 font-mono text-xs text-signal-blue">
              {sim.impactedCallSites.map((site) => (
                <li key={site} className="flex items-center gap-2">
                  <ArrowRight className="h-3 w-3 shrink-0" />
                  <span>{site}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="border-t border-slate-800 pt-3">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-amber-300">
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>Remaining Uncertainty</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
              {sim.uncertaintyNote}
            </p>
          </div>
        </div>
      </div>

      <p className="mt-4 font-mono text-[11px] text-slate-400">
        * Simulated pre-upgrade comparison; compatibility items show sample metadata and pending CI test gates rather than fabricated test runs.
      </p>
    </div>
  );
}
