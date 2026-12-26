"use client";

import dynamic from "next/dynamic";
import { useRef, useState } from "react";

const AttackPathExplorer = dynamic(
  () => import("@/components/demos/AttackPathExplorer").then((m) => m.AttackPathExplorer),
  {
    loading: () => (
      <div className="border border-slate-800 bg-navy-950 p-10 font-mono text-xs text-slate-400">
        Loading Attack Path Explorer...
      </div>
    ),
  }
);

const WhatIfSimulatorDemo = dynamic(
  () => import("@/components/demos/WhatIfSimulatorDemo").then((m) => m.WhatIfSimulatorDemo),
  {
    loading: () => (
      <div className="border border-slate-800 bg-navy-950 p-10 font-mono text-xs text-slate-400">
        Loading What-if Simulator...
      </div>
    ),
  }
);

const ContinuousTimelineDemo = dynamic(
  () =>
    import("@/components/demos/ContinuousTimelineDemo").then(
      (m) => m.ContinuousTimelineDemo
    ),
  {
    loading: () => (
      <div className="border border-slate-800 bg-navy-950 p-10 font-mono text-xs text-slate-400">
        Loading Continuous Evidence Timeline...
      </div>
    ),
  }
);

const DEMO_TABS = [
  { id: "attack" as const, label: "A. Attack Path Explorer" },
  { id: "whatif" as const, label: "B. What-if Simulator" },
  { id: "continuous" as const, label: "C. Continuous Timeline" },
];

export function InteractiveDemosSection() {
  const [activeTab, setActiveTab] = useState<"attack" | "whatif" | "continuous">("attack");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  return (
    <section
      id="demos"
      aria-label="Interactive Security Demonstrations"
      className="border-b border-slate-800/80 bg-navy-950/35 py-20"
    >
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="max-w-2xl">
            <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
              Interactive Workbench // Simulated Corpus
            </div>
            <h2 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-signal-ice">
              Inspect paths, simulate fixes, and track drift.
            </h2>
          </div>

          <div
            role="tablist"
            aria-label="Interactive Demonstrations"
            className="flex flex-wrap gap-2"
          >
            {DEMO_TABS.map((tab, idx) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    tabRefs.current[idx] = el;
                  }}
                  id={`demo-tab-${tab.id}`}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  aria-controls={`demo-panel-${tab.id}`}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => {
                    if (e.key === "ArrowRight") {
                      const next = (idx + 1) % DEMO_TABS.length;
                      setActiveTab(DEMO_TABS[next].id);
                      tabRefs.current[next]?.focus();
                    } else if (e.key === "ArrowLeft") {
                      const prev = (idx - 1 + DEMO_TABS.length) % DEMO_TABS.length;
                      setActiveTab(DEMO_TABS[prev].id);
                      tabRefs.current[prev]?.focus();
                    } else if (e.key === "Home") {
                      setActiveTab(DEMO_TABS[0].id);
                      tabRefs.current[0]?.focus();
                    } else if (e.key === "End") {
                      const last = DEMO_TABS.length - 1;
                      setActiveTab(DEMO_TABS[last].id);
                      tabRefs.current[last]?.focus();
                    }
                  }}
                  className={`border px-4 py-2 font-mono text-xs transition ${selected
                      ? "border-signal-blue bg-signal-blue/15 text-signal-ice"
                      : "border-slate-800 bg-graphite text-slate-400 hover:border-slate-600"
                    }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        <div
          id={`demo-panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`demo-tab-${activeTab}`}
          tabIndex={0}
          className="mt-8 focus:outline-none"
        >
          {activeTab === "attack" && <AttackPathExplorer />}
          {activeTab === "whatif" && <WhatIfSimulatorDemo />}
          {activeTab === "continuous" && <ContinuousTimelineDemo />}
        </div>
      </div>
    </section>
  );
}
