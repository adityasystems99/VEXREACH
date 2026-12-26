"use client";

import { AlertCircle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { useState } from "react";
import {
  SIMULATED_ATTACK_SCENARIOS,
  type SimulatedGraphNode,
} from "@/config/simulations";

const NODE_COLORS: Record<SimulatedGraphNode["kind"], string> = {
  entry: "#38BDF8",
  app: "#94A3B8",
  dependency: "#64748B",
  vulnerable_fn: "#EF4444",
  runtime_shield: "#10B981",
};

const NODE_ROLE_LABELS: Record<SimulatedGraphNode["kind"], string> = {
  entry: "Application Entry Point",
  app: "Application Function",
  dependency: "Clean / Inactive Sibling",
  vulnerable_fn: "Candidate Vulnerable Function",
  runtime_shield: "Runtime Observation Guard",
};

function edgeEndpoints(from: SimulatedGraphNode, to: SimulatedGraphNode, pad = 22) {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const dist = Math.hypot(dx, dy) || 1;
  return {
    x1: from.x + (dx / dist) * pad,
    y1: from.y + (dy / dist) * pad,
    x2: to.x - (dx / dist) * pad,
    y2: to.y - (dy / dist) * pad,
  };
}

export function AttackPathExplorer() {
  const [scenarioIdx, setScenarioIdx] = useState(0);
  const [selectedNodeId, setSelectedNodeId] = useState<string>("ep");

  const scenario = SIMULATED_ATTACK_SCENARIOS[scenarioIdx];
  const nodeMap = new Map(scenario.nodes.map((n) => [n.id, n]));
  const activeNode = nodeMap.get(selectedNodeId) ?? scenario.nodes[0];

  const handleSelectScenario = (idx: number) => {
    setScenarioIdx(idx);
    setSelectedNodeId(SIMULATED_ATTACK_SCENARIOS[idx].nodes[0].id);
  };

  return (
    <div className="border border-slate-800 bg-navy-950/85 p-5 sm:p-7">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-signal-blue">
            Demo A // Attack Path Explorer
          </span>
          <h3 className="mt-1 font-serif text-2xl text-signal-ice">
            Trace Application Ingress to Candidate Symbols
          </h3>
        </div>
        <span className="border border-signal-amber/40 bg-signal-amber/10 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-amber-200">
          Simulated Demonstration Data
        </span>
      </div>

      {/* Scenario Switcher */}
      <div className="mt-5 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        {SIMULATED_ATTACK_SCENARIOS.map((sc, idx) => (
          <button
            key={sc.id}
            type="button"
            onClick={() => handleSelectScenario(idx)}
            className={`border px-3.5 py-2.5 text-left transition ${scenarioIdx === idx
                ? "border-signal-blue bg-signal-blue/10 text-signal-ice"
                : "border-slate-800 bg-graphite/70 text-slate-300 hover:border-slate-600"
              }`}
          >
            <div className="font-mono text-[10px] uppercase tracking-wider text-signal-blue">
              {sc.ecosystem} · {sc.vulnerabilityId}
            </div>
            <div className="mt-1 text-xs font-medium">{sc.title}</div>
          </button>
        ))}
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Interactive SVG Call Graph */}
        <div className="border border-slate-800 bg-graphite p-4 lg:col-span-7">
          <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-slate-400">
            <span>Click any node to inspect state</span>
            <span
              className={
                scenario.reachabilityState === "reachable"
                  ? "text-signal-red"
                  : "text-signal-amber"
              }
            >
              {scenario.reachabilityState}
            </span>
          </div>

          <svg viewBox="0 0 540 270" className="w-full select-none" aria-label="Attack Path Call Graph">
            <defs>
              <marker
                id="demo-arrow-active"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto"
              >
                <path d="M 0 1 L 8 5 L 0 9 z" fill="#38BDF8" />
              </marker>
            </defs>

            {scenario.edges.map((edge, i) => {
              const from = nodeMap.get(edge.from);
              const to = nodeMap.get(edge.to);
              if (!from || !to) return null;
              const pts = edgeEndpoints(from, to);
              const touched = activeNode.id === edge.from || activeNode.id === edge.to;
              return (
                <g key={`${edge.from}-${edge.to}-${i}`}>
                  <line
                    x1={pts.x1}
                    y1={pts.y1}
                    x2={pts.x2}
                    y2={pts.y2}
                    stroke={edge.active ? "#38BDF8" : touched ? "#64748B" : "#334155"}
                    strokeWidth={edge.active ? (touched ? 2.6 : 2) : 1.2}
                    strokeDasharray={edge.active ? undefined : "4 4"}
                    markerEnd={edge.active ? "url(#demo-arrow-active)" : undefined}
                  />
                  {edge.note && (
                    <text
                      x={(from.x + to.x) / 2}
                      y={(from.y + to.y) / 2 - 12}
                      textAnchor="middle"
                      fill="#94A3B8"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {edge.note}
                    </text>
                  )}
                </g>
              );
            })}

            {scenario.nodes.map((node) => {
              const stroke = NODE_COLORS[node.kind];
              const isSelected = activeNode.id === node.id;
              return (
                <g
                  key={node.id}
                  onClick={() => setSelectedNodeId(node.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedNodeId(node.id);
                    }
                  }}
                  aria-label={`Select node ${node.label}`}
                  className="cursor-pointer focus:outline-none"
                >
                  <circle
                    cx={node.x}
                    cy={node.y}
                    r={isSelected ? 22 : 17}
                    fill="#0A111F"
                    stroke={stroke}
                    strokeWidth={isSelected ? 2.4 : 1.4}
                  />
                  <circle cx={node.x} cy={node.y} r="4.5" fill={stroke} />
                  <text
                    x={node.x}
                    y={node.y + 34}
                    textAnchor="middle"
                    fill={isSelected ? "#F8FAFC" : "#CBD5E1"}
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    {node.label}
                  </text>
                </g>
              );
            })}
          </svg>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3 font-mono text-[11px] text-slate-300">
            <div>
              <span className="text-signal-blue">Selected Node:</span> {activeNode.label}{" "}
              <span className="text-slate-400">({NODE_ROLE_LABELS[activeNode.kind]})</span>
            </div>
            <div className="flex items-center gap-3 text-[10px] text-slate-400">
              <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-signal-blue" />Entry</span>
              <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-slate-400" />Caller</span>
              <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-signal-red" />Candidate CVE Fn</span>
            </div>
          </div>
        </div>

        {/* Right: Evidence, Data Flow & Strict Non-Conflated Assumptions */}
        <div className="space-y-4 lg:col-span-5">
          <div className="grid grid-cols-2 gap-2.5 font-mono text-xs">
            <div className="border border-slate-800 bg-graphite p-3">
              <div className="text-[10px] uppercase text-slate-400">Exposure Surface</div>
              <div className="mt-1 text-signal-ice">{scenario.exposureSurface}</div>
            </div>
            <div className="border border-slate-800 bg-graphite p-3">
              <div className="text-[10px] uppercase text-slate-400">OpenVEX Policy</div>
              <div
                className={`mt-1 font-semibold ${scenario.openvexDecision === "affected"
                    ? "text-signal-red"
                    : "text-signal-amber"
                  }`}
              >
                {scenario.openvexDecision}
              </div>
            </div>
            <div className="border border-slate-800 bg-graphite p-3">
              <div className="text-[10px] uppercase text-slate-400">Taint Status</div>
              <div className="mt-1 text-signal-blue">{scenario.dataFlowStatus}</div>
            </div>
            <div className="border border-slate-800 bg-graphite p-3">
              <div className="text-[10px] uppercase text-slate-400">Exploit Proven</div>
              <div className="mt-1 text-slate-200">false (separate gate)</div>
            </div>
          </div>

          <div className="border border-slate-800 bg-graphite p-4">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-signal-blue">
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>Supporting Static Evidence</span>
            </div>
            <ul className="mt-2.5 space-y-2 text-xs text-slate-300">
              {scenario.evidenceChain.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <span className="mt-1 h-1.5 w-1.5 shrink-0 bg-signal-blue" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="border border-signal-amber/35 bg-signal-amber/5 p-4">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-amber-300">
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>Explicit Analytical Assumptions</span>
            </div>
            <ul className="mt-2 space-y-1.5 text-xs text-slate-300">
              {scenario.assumptions.map((note) => (
                <li key={note} className="flex items-start gap-2">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300/80" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      <p className="mt-4 flex items-center gap-2 font-mono text-[11px] text-slate-400">
        <AlertCircle className="h-3.5 w-3.5 text-signal-amber" />
        <span>
          Simulated scenario data derived from VEXReach test corpus fixtures; live scans preserve SHA-256 evidence files.
        </span>
      </p>
    </div>
  );
}
