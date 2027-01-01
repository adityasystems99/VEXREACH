export type ImplementationMaturity = "implemented_verified" | "requires_external_collector";

export interface EngineCapability {
  readonly id: string;
  readonly number: string;
  readonly title: string;
  readonly subtitle: string;
  readonly summary: string;
  readonly artifacts: readonly string[];
  readonly boundaryNote: string;
  readonly maturity: ImplementationMaturity;
}

export const ENGINE_CAPABILITIES: readonly EngineCapability[] = [
  {
    id: "discovery",
    number: "01",
    title: "Discovery Engine",
    subtitle: "Trivy, CycloneDX 1.4–1.6 & OSV.dev Normalization",
    summary:
      "Runs bounded filesystem scanning (`shell=False`), extracts CycloneDX components and dependency scopes, enriches aliases and version ranges via OSV.dev with SHA-256 SQLite caching, and preserves raw evidence.",
    artifacts: ["sbom-cyclonedx.json", "raw-trivy-vuln.json", "raw-osv-responses.json"],
    boundaryNote: "Requires external Trivy CLI binary for live filesystem scans; offline OSV fixtures verified.",
    maturity: "requires_external_collector",
  },
  {
    id: "ai-intel",
    number: "02",
    title: "AI Security Intelligence",
    subtitle: "Quarantined Advisory, Diff & Candidate Symbol Extraction",
    summary:
      "Parses upstream patches and diffs via SSRF-guarded fetchers, isolates untrusted text with per-request nonce tags, strips unauthorized AI verdicts, and validates candidate symbols against dependency ASTs.",
    artifacts: ["ai-intelligence.json", "raw-patch-evidence.json", "candidate_symbols.json"],
    boundaryNote: "AI proposals remain `ai_assisted_unverified` unless deterministically verified in dependency source.",
    maturity: "implemented_verified",
  },
  {
    id: "hybrid-reachability",
    number: "03",
    title: "Hybrid Reachability",
    subtitle: "Python & Go Static AST Call Graphs + Runtime Ingestion",
    summary:
      "Builds bounded call graphs across Python (`ast` + `networkx`) and Go (`go/ast` + `go_worker`), flagging dynamic dispatch (`getattr`, `eval`, `reflect`, interfaces) as `unresolved` rather than falsely safe.",
    artifacts: ["reachability-analysis.json", "call-graph.json", "contracts/analysis_contract.json"],
    boundaryNote: "Static Python/Go AST core verified; live Linux eBPF/OpenTelemetry probe collectors run externally.",
    maturity: "requires_external_collector",
  },
  {
    id: "attack-path",
    number: "04",
    title: "Attack Path Intelligence",
    subtitle: "Exposure Surfaces, Auth Barriers & Conservative Taint",
    summary:
      "Classifies ingress routes (FastAPI, Flask, Go HTTP, Cobra, Typer, Click), records `Depends`/auth barriers, and propagates intra-procedural Python taint without equating reachability to exploitability.",
    artifacts: ["attack-paths.json"],
    boundaryNote: "Distinguishes `tainted_flow_observed` from `call_path_only_taint_not_proven` explicitly.",
    maturity: "implemented_verified",
  },
  {
    id: "risk",
    number: "05",
    title: "Risk Intelligence",
    subtitle: "Explainable Priority Scoring (CVSS, EPSS, CISA KEV & Context)",
    summary:
      "Combines CVSS base score, FIRST EPSS percentile, CISA KEV catalog signals, reachability, exposure surface, runtime traces, and workload criticality into auditable `P0_CRITICAL`–`P4_MITIGATED` factors.",
    artifacts: ["risk-assessment.json"],
    boundaryNote: "Score ranks remediation priority [0–100]; never claims mathematical probability of exploit or `exploitability_established=true`.",
    maturity: "implemented_verified",
  },
  {
    id: "what-if",
    number: "06",
    title: "What-if Security Simulator",
    subtitle: "Pre-Upgrade Advisory Projection & Impacted Call Sites",
    summary:
      "Evaluates candidate package version upgrades against OSV affected/fixed boundaries, identifies application call sites referencing the dependency, and gates verification pending isolated tests.",
    artifacts: ["POST /api/v1/assessments/{id}/simulate → WhatIfSimulationReport"],
    boundaryNote: "Emits `pending_isolated_test_verification`; isolated CI test suite runs confirm runtime compatibility.",
    maturity: "requires_external_collector",
  },
  {
    id: "continuous",
    number: "07",
    title: "Continuous Evidence Intelligence",
    subtitle: "Drift Detection & Selective Engine Invalidation",
    summary:
      "Monitors source snapshot SHA-256 changes, SBOM package bumps, newly published advisories, and runtime observations to identify affected CVEs and minimal engines requiring re-execution.",
    artifacts: [
      "POST /api/v1/assessments/{id}/reassess-plan → ContinuousReassessmentPlan",
      "POST /api/v1/webhooks/ci",
    ],
    boundaryNote: "Reassessment planner implemented; live cluster-wide webhook loops require CI/CD & K8s integration.",
    maturity: "requires_external_collector",
  },
  {
    id: "openvex",
    number: "08",
    title: "Evidence & OpenVEX Engine",
    subtitle: "Fail-Closed Policy Decisions & Monotonic Statement History",
    summary:
      "Enforces OpenVEX 0.2.0 invariants, blocks `not_affected` verdicts whenever SBOM, OSV intelligence, dependency verification, or static traversal are incomplete, and versions statements in SQLite.",
    artifacts: ["openvex.vex.json", "policy-evaluation.json", "provenance.json"],
    boundaryNote: "Runtime non-observation never triggers `not_affected`; uncertainty explicitly preserves `under_investigation`.",
    maturity: "implemented_verified",
  },
] as const;
