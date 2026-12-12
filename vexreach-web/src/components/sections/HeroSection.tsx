"use client";

import { ArrowDown, ArrowRight, ShieldCheck, Terminal } from "lucide-react";
import { SITE_CONFIG } from "@/config/site";

export function HeroSection() {
  return (
    <section
      aria-label="VEXReach Introduction"
      className="relative overflow-hidden border-b border-slate-800/80 tech-grid-bg"
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(circle at 75% 32%, rgba(56,189,248,0.09) 0%, rgba(10,17,31,0.45) 45%, rgba(6,9,15,0.96) 80%)",
        }}
      />

      <div className="relative mx-auto max-w-7xl px-4 pb-16 pt-16 sm:px-6 sm:pt-24 lg:px-8 lg:pb-24">
        <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <div className="inline-flex items-center gap-2 border border-signal-blue/35 bg-navy-950/90 px-3 py-1 font-mono text-[11px] uppercase tracking-[0.2em] text-signal-blue">
              <Terminal className="h-3.5 w-3.5" />
              <span>AI-Assisted · Kubernetes-Native · OpenVEX 0.2.0</span>
            </div>

            <h1 className="mt-6 font-serif text-5xl sm:text-6xl lg:text-[4.25rem] font-normal leading-[1.03] tracking-tight text-signal-ice">
              Understand the path.
              <span className="mt-1 block text-signal-blue">Prove the risk.</span>
            </h1>

            <p className="mt-6 max-w-2xl text-base sm:text-lg font-light leading-relaxed text-slate-300">
              {SITE_CONFIG.positioning}
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3.5">
              <a
                href="#journey"
                className="inline-flex items-center gap-2 border border-signal-blue bg-signal-blue/15 px-5 py-3 font-mono text-xs uppercase tracking-[0.16em] text-signal-ice transition hover:bg-signal-blue/25"
              >
                <span>Trace the Six Stages</span>
                <ArrowDown className="h-3.5 w-3.5" />
              </a>
              <a
                href="#demos"
                className="inline-flex items-center gap-2 border border-slate-700 bg-navy-950 px-5 py-3 font-mono text-xs uppercase tracking-[0.16em] text-slate-200 transition hover:border-signal-blue/60"
              >
                <span>Interactive Explorers</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </a>
              <a
                href="#integration"
                className="inline-flex items-center gap-2 border border-slate-800 px-4 py-3 font-mono text-xs uppercase tracking-[0.16em] text-slate-300 transition hover:border-signal-amber/60 hover:text-amber-200"
              >
                <span>Inspect Local API</span>
              </a>
            </div>
          </div>

          {/* Right side: crisp terminal evidence invariant matrix */}
          <div className="lg:col-span-5">
            <div className="border border-slate-800 bg-navy-950/90 p-5 sm:p-6">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3 font-mono text-[11px] uppercase tracking-[0.18em] text-slate-400">
                <span>Evidence Discipline</span>
                <span className="inline-flex items-center gap-1.5 text-signal-blue">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Non-Conflated Model
                </span>
              </div>

              <div className="mt-4 space-y-3 font-mono text-xs">
                {[
                  {
                    state: "01. vulnerable_dependency_detected",
                    rule: "Manifest/SBOM presence != execution reachability",
                    tone: "text-signal-red",
                  },
                  {
                    state: "02. candidate_symbol_verified",
                    rule: "Patch/AI proposals checked against dependency AST",
                    tone: "text-signal-amber",
                  },
                  {
                    state: "03. static_path_identified",
                    rule: "Call path found != practical exploitability proven",
                    tone: "text-signal-blue",
                  },
                  {
                    state: "04. runtime_execution_observed",
                    rule: "Unobserved runtime never implies not_affected",
                    tone: "text-slate-300",
                  },
                ].map((row) => (
                  <div
                    key={row.state}
                    className="border-l-2 border-slate-700 bg-graphite/70 px-3.5 py-2.5"
                  >
                    <div className={`font-semibold ${row.tone}`}>{row.state}</div>
                    <div className="mt-1 text-[11px] text-slate-400">{row.rule}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
