import { Box, Cpu, Server } from "lucide-react";

export function ArchitectureSection() {
  return (
    <section
      id="architecture"
      aria-label="System and Deployment Architecture"
      className="border-b border-slate-800/80 bg-graphite py-20"
    >
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="max-w-3xl">
          <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
            Architecture Overview // 8-Engine Pipeline
          </div>
          <h2 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-signal-ice">
            Modular core with deterministic policy boundaries.
          </h2>
          <p className="mt-4 text-sm sm:text-base font-light leading-relaxed text-slate-300">
            VEXReach separates ingestion, AI-assisted symbol hints, static AST traversal, risk prioritization, and deterministic OpenVEX 0.2.0 policy decisions behind versioned contracts.
          </p>
        </div>

        {/* Visual Pipeline Architecture Diagram */}
        <div className="mt-10 border border-slate-800 bg-navy-950/85 p-5 sm:p-7">
          <div className="mb-4 flex items-center justify-between font-mono text-[11px] uppercase tracking-[0.18em] text-slate-400">
            <span>System Pipeline Diagram // Modular Monolith</span>
            <span className="text-signal-blue">Strict Pydantic Boundaries</span>
          </div>

          <svg viewBox="0 0 920 230" className="w-full select-none" aria-label="VEXReach System Pipeline Architecture Diagram">
            <defs>
              <marker id="arch-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
                <path d="M 0 1 L 8 5 L 0 9 z" fill="#38BDF8" />
              </marker>
            </defs>

            {[
              { x: 14, y: 36, w: 145, h: 74, code: "01 // DISCOVERY", name: "Trivy + CycloneDX", sub: "OSV.dev + Cache" },
              { x: 192, y: 36, w: 145, h: 74, code: "02 // AI + SYMBOLS", name: "Patch & AST Check", sub: "Quarantined LLM" },
              { x: 370, y: 36, w: 155, h: 74, code: "03 // HYBRID GRAPH", name: "Python + Go AST", sub: "analysis_contract.json" },
              { x: 558, y: 36, w: 155, h: 74, code: "04 // CONTEXT", name: "Attack Path & Risk", sub: "EPSS / KEV / Taint" },
              { x: 746, y: 36, w: 160, h: 74, code: "05 // DECISION", name: "OpenVEX 0.2.0", sub: "SQLite History" },
            ].map((blk, i) => (
              <g key={blk.code}>
                <rect x={blk.x} y={blk.y} width={blk.w} height={blk.h} rx="2" fill="#06090F" stroke={i === 4 ? "#10B981" : "#38BDF8"} strokeWidth="1.2" />
                <text x={blk.x + 10} y={blk.y + 20} fill="#38BDF8" fontSize="8.5" fontFamily="monospace">{blk.code}</text>
                <text x={blk.x + 10} y={blk.y + 41} fill="#F8FAFC" fontSize="11.5" fontFamily="sans-serif">{blk.name}</text>
                <text x={blk.x + 10} y={blk.y + 60} fill="#94A3B8" fontSize="9.5" fontFamily="monospace">{blk.sub}</text>
                {i < 4 && (
                  <line x1={blk.x + blk.w + 2} y1={blk.y + 37} x2={blk.x + blk.w + 30} y2={blk.y + 37} stroke="#38BDF8" strokeWidth="1.4" markerEnd="url(#arch-arrow)" />
                )}
              </g>
            ))}

            {/* Bottom feedback engines */}
            <rect x="192" y="146" width="235" height="58" rx="2" fill="#06090F" stroke="#F59E0B" strokeWidth="1.1" />
            <text x="206" y="167" fill="#F59E0B" fontSize="9" fontFamily="monospace">06 // WHAT-IF SIMULATOR</text>
            <text x="206" y="187" fill="#CBD5E1" fontSize="10" fontFamily="monospace">Upgrade Ranges + Test Gate</text>

            <rect x="462" y="146" width="250" height="58" rx="2" fill="#06090F" stroke="#F59E0B" strokeWidth="1.1" />
            <text x="476" y="167" fill="#F59E0B" fontSize="9" fontFamily="monospace">07 // CONTINUOUS DRIFT</text>
            <text x="476" y="187" fill="#CBD5E1" fontSize="10" fontFamily="monospace">SHA-256 / SBOM / Runtime</text>

            <line x1="447" y1="146" x2="447" y2="112" stroke="#F59E0B" strokeWidth="1.2" strokeDasharray="3 3" />
            <line x1="628" y1="146" x2="628" y2="112" stroke="#F59E0B" strokeWidth="1.2" strokeDasharray="3 3" />
          </svg>
        </div>

        {/* Dedicated Deployment Architecture Section */}
        <div id="deployment" className="mt-16 border-t border-slate-800/80 pt-14">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-3xl">
              <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
                Deployment Architecture // Zero Mandatory Cluster
              </div>
              <h3 className="mt-3 font-serif text-3xl sm:text-4xl font-normal text-signal-ice">
                Run locally, in hardened containers, or via namespace-scoped Kubernetes jobs.
              </h3>
            </div>
            <span className="border border-signal-amber/40 bg-signal-amber/10 px-3 py-1 font-mono text-[10px] uppercase tracking-wider text-amber-200">
              RBAC Boundary: Never cluster-admin
            </span>
          </div>

          {/* Deployment Topology SVG */}
          <div className="mt-8 border border-slate-800 bg-navy-950/85 p-5 sm:p-6">
            <div className="mb-3 font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">
              Deployment Topology // Control-Plane Separation &amp; Secret Isolation
            </div>
            <svg viewBox="0 0 920 156" className="w-full select-none" aria-label="VEXReach Deployment Architecture Topology">
              <rect x="12" y="18" width="275" height="120" rx="2" fill="#06090F" stroke="#38BDF8" strokeWidth="1.2" />
              <text x="26" y="42" fill="#38BDF8" fontSize="9.5" fontFamily="monospace">MODE A // STANDALONE CLI + API</text>
              <text x="26" y="66" fill="#F8FAFC" fontSize="11.5" fontFamily="sans-serif">FastAPI v1 + Typer CLI + SQLite</text>
              <text x="26" y="88" fill="#94A3B8" fontSize="9.5" fontFamily="monospace">Local Python AST &amp; vexreach-go-analyze</text>
              <text x="26" y="114" fill="#34D399" fontSize="9" fontFamily="monospace">Verified on host &amp; CI without K8s</text>

              <line x1="288" y1="78" x2="322" y2="78" stroke="#38BDF8" strokeWidth="1.3" strokeDasharray="3 3" />

              <rect x="324" y="18" width="275" height="120" rx="2" fill="#06090F" stroke="#38BDF8" strokeWidth="1.2" />
              <text x="338" y="42" fill="#38BDF8" fontSize="9.5" fontFamily="monospace">MODE B // HARDENED CONTAINER</text>
              <text x="338" y="66" fill="#F8FAFC" fontSize="11.5" fontFamily="sans-serif">Multi-Stage Python + Go Image</text>
              <text x="338" y="88" fill="#94A3B8" fontSize="9.5" fontFamily="monospace">UID 10001 · cap_drop: ALL · ro-rootfs</text>
              <text x="338" y="114" fill="#94A3B8" fontSize="9" fontFamily="monospace">Docker &amp; Compose API worker target</text>

              <line x1="600" y1="78" x2="634" y2="78" stroke="#F59E0B" strokeWidth="1.3" strokeDasharray="3 3" />

              <rect x="636" y="18" width="272" height="120" rx="2" fill="#06090F" stroke="#F59E0B" strokeWidth="1.2" />
              <text x="650" y="42" fill="#F59E0B" fontSize="9.5" fontFamily="monospace">MODE C // KUBERNETES OPERATOR</text>
              <text x="650" y="66" fill="#F8FAFC" fontSize="11.5" fontFamily="sans-serif">VulnerabilityAssessment CRD (v1alpha1)</text>
              <text x="650" y="88" fill="#94A3B8" fontSize="9.5" fontFamily="monospace">Go controller + Namespace Role/Job</text>
              <text x="650" y="114" fill="#F59E0B" fontSize="9" fontFamily="monospace">Planner unit-tested · no in-cluster CI run</text>
            </svg>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-3">
            {[
              {
                icon: <Cpu className="h-4 w-4 text-signal-blue" />,
                title: "Standalone CLI & Local API",
                badge: "Zero Cluster Required",
                body: "Runs `vexreach scan`, Python + Go reachability, and FastAPI REST v1 locally on developer hosts or CI runners backed by SQLite.",
              },
              {
                icon: <Box className="h-4 w-4 text-signal-blue" />,
                title: "Multi-Stage Hardened Container",
                badge: "UID 10001 · Read-Only Root",
                body: "Docker & Compose backend image pre-compiles `vexreach-go-analyze` alongside Python FastAPI with `cap_drop: ALL` and `no-new-privileges`.",
              },
              {
                icon: <Server className="h-4 w-4 text-signal-blue" />,
                title: "Kubernetes Jobs & Go Operator",
                badge: "Namespace-Scoped RBAC",
                body: "Includes `VulnerabilityAssessment` CRD (`v1alpha1`), least-privilege Role/RoleBinding (never `cluster-admin`), Helm chart, and unit-tested Go operator planner.",
              },
            ].map((mode) => (
              <div key={mode.title} className="border border-slate-800 bg-navy-950/70 p-6">
                <div className="flex items-center justify-between gap-2">
                  {mode.icon}
                  <span className="border border-slate-700 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                    {mode.badge}
                  </span>
                </div>
                <h4 className="mt-4 font-serif text-2xl text-signal-ice">{mode.title}</h4>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">{mode.body}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
