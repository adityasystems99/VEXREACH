export interface SimulatedGraphNode {
  readonly id: string;
  readonly label: string;
  readonly kind: "entry" | "app" | "dependency" | "vulnerable_fn" | "runtime_shield";
  readonly x: number;
  readonly y: number;
}

export interface SimulatedGraphEdge {
  readonly from: string;
  readonly to: string;
  readonly active: boolean;
  readonly note?: string;
}

export interface SimulatedAttackScenario {
  readonly id: string;
  readonly title: string;
  readonly ecosystem: "PyPI (Python)" | "Go Module";
  readonly vulnerabilityId: string;
  readonly severity: "HIGH" | "CRITICAL";
  readonly exposureSurface: string;
  readonly reachabilityState:
  | "reachable"
  | "no_path_within_supported_subset"
  | "unresolved";
  readonly dataFlowStatus: string;
  readonly openvexDecision: "affected" | "under_investigation";
  readonly nodes: readonly SimulatedGraphNode[];
  readonly edges: readonly SimulatedGraphEdge[];
  readonly evidenceChain: readonly string[];
  readonly assumptions: readonly string[];
}

export const SIMULATED_ATTACK_SCENARIOS: readonly SimulatedAttackScenario[] = [
  {
    id: "pypi-requests-reachable",
    title: "Public FastAPI Route -> requests.get",
    ecosystem: "PyPI (Python)",
    vulnerabilityId: "CVE-2023-32681",
    severity: "HIGH",
    exposureSurface: "network_http_public",
    reachabilityState: "reachable",
    dataFlowStatus: "tainted_flow_observed",
    openvexDecision: "affected",
    nodes: [
      { id: "ep", label: "routes.fetch_webhook", kind: "entry", x: 75, y: 120 },
      { id: "svc", label: "client.pull_metadata", kind: "app", x: 255, y: 120 },
      { id: "fn", label: "requests.get", kind: "vulnerable_fn", x: 455, y: 120 },
      { id: "alt", label: "yaml.safe_load (clean)", kind: "dependency", x: 255, y: 215 },
    ],
    edges: [
      { from: "ep", to: "svc", active: true, note: "forwards target_url param" },
      { from: "svc", to: "fn", active: true, note: "unvalidated URL passed to requests.get" },
      { from: "ep", to: "alt", active: false },
    ],
    evidenceChain: [
      "SBOM coordinate: pkg:pypi/requests@2.28.1 (direct dependency)",
      "Candidate symbol requests.get verified in dependency AST source",
      "FastAPI route ingress without static Depends(auth) barrier observed",
      "Static call path: routes.fetch_webhook -> client.pull_metadata -> requests.get",
    ],
    assumptions: [
      "Static reachability establishes a potential call path; practical Proxy-Authorization leak still depends on cross-origin HTTP redirect behavior at runtime.",
      "exploitability_established remains false until independent runtime/exploit validation confirms target redirect conditions.",
    ],
  },
  {
    id: "pypi-pyyaml-dead",
    title: "Unused Helper -> yaml.load (Protected Subset)",
    ecosystem: "PyPI (Python)",
    vulnerabilityId: "CVE-2020-14343",
    severity: "CRITICAL",
    exposureSurface: "internal_only_no_entry_path",
    reachabilityState: "no_path_within_supported_subset",
    dataFlowStatus: "no_static_path",
    openvexDecision: "under_investigation",
    nodes: [
      { id: "ep", label: "routes.healthz", kind: "entry", x: 75, y: 120 },
      { id: "svc", label: "service.status_ok", kind: "app", x: 255, y: 120 },
      { id: "dead", label: "legacy.import_yaml", kind: "app", x: 255, y: 215 },
      { id: "fn", label: "yaml.load", kind: "vulnerable_fn", x: 455, y: 215 },
    ],
    edges: [
      { from: "ep", to: "svc", active: true },
      { from: "dead", to: "fn", active: false, note: "unreachable from active entry points" },
    ],
    evidenceChain: [
      "Entry point routes.healthz has zero directed paths to yaml.load within AST subset",
      "No dynamic getattr/eval constructs detected in repository",
      "Retained conservatively as under_investigation if dependency source/OSV intelligence is incomplete",
    ],
    assumptions: [
      "VEXReach never claims `not_affected` unless full SBOM completeness, conflict-free OSV data, and dependency AST verification all pass.",
    ],
  },
  {
    id: "go-yaml-goroutine",
    title: "Go HTTP Handler -> goroutine -> yaml.Unmarshal",
    ecosystem: "Go Module",
    vulnerabilityId: "CVE-2022-28948",
    severity: "HIGH",
    exposureSurface: "network_http_public",
    reachabilityState: "reachable",
    dataFlowStatus: "call_path_only_taint_not_proven",
    openvexDecision: "affected",
    nodes: [
      { id: "ep", label: "main.ParseConfigHandler (/parse)", kind: "entry", x: 95, y: 120 },
      { id: "fn", label: "gopkg.in/yaml.v2.Unmarshal", kind: "vulnerable_fn", x: 445, y: 120 },
      { id: "h2", label: "main.HealthHandler (/healthz)", kind: "dependency", x: 265, y: 215 },
    ],
    edges: [
      { from: "ep", to: "fn", active: true, note: "invoked inside go func() closure" },
      { from: "ep", to: "h2", active: false },
    ],
    evidenceChain: [
      "Go AST worker detected http.HandleFunc('/parse', ParseConfigHandler)",
      "Verified gopkg.in/yaml.v2.Unmarshal present in dependency Go AST",
      "Inter-procedural Go taint marked conservatively: call_path_only_taint_not_proven",
    ],
    assumptions: [
      "Go static analyzer confirms call-graph reachability across goroutine closure; SSA pointer taint requires deeper data-flow confirmation.",
    ],
  },
];

export interface WhatIfUpgradeOption {
  readonly id: string;
  readonly packageName: string;
  readonly currentVersion: string;
  readonly proposedVersion: string;
  readonly cveId: string;
  readonly callerLabel: string;
  readonly targetLabel: string;
  readonly osvOutcome: "resolved_in_advisory_ranges" | "remains_affected";
  readonly impactedCallSites: readonly string[];
  readonly compatibilityChecks: readonly {
    readonly check: string;
    readonly result: "static_signature_preserved" | "requires_isolated_suite";
    readonly detail: string;
  }[];
  readonly uncertaintyNote: string;
}

export const SIMULATED_UPGRADES: readonly WhatIfUpgradeOption[] = [
  {
    id: "req-2-31-0",
    packageName: "requests",
    currentVersion: "2.28.1",
    proposedVersion: "2.31.0",
    cveId: "CVE-2023-32681",
    callerLabel: "routes.fetch",
    targetLabel: "requests.get",
    osvOutcome: "resolved_in_advisory_ranges",
    impactedCallSites: [
      "routes.fetch_webhook -> client.pull_metadata -> requests.get",
    ],
    compatibilityChecks: [
      {
        check: "OSV Affected Range Evaluation",
        result: "static_signature_preserved",
        detail: "2.31.0 >= fixed boundary (2.31.0); outside affected interval [2.3.0, 2.31.0).",
      },
      {
        check: "Isolated Regression Test Gate",
        result: "requires_isolated_suite",
        detail: "Status: pending_isolated_test_verification — sample test gate awaiting isolated CI run for proxy redirect behavior.",
      },
    ],
    uncertaintyNote:
      "Upgrade resolves CVE-2023-32681 in OSV ranges, but safe production rollout still requires passing isolated repository tests (proxy header handling changed in 2.31.0).",
  },
  {
    id: "req-2-30-0",
    packageName: "requests",
    currentVersion: "2.28.1",
    proposedVersion: "2.30.0",
    cveId: "CVE-2023-32681",
    callerLabel: "routes.fetch",
    targetLabel: "requests.get",
    osvOutcome: "remains_affected",
    impactedCallSites: [
      "routes.fetch_webhook -> client.pull_metadata -> requests.get",
    ],
    compatibilityChecks: [
      {
        check: "OSV Affected Range Evaluation",
        result: "requires_isolated_suite",
        detail: "2.30.0 remains strictly inside OSV affected interval [2.3.0, 2.31.0).",
      },
    ],
    uncertaintyNote:
      "Partial bump fails to cross the fixed boundary (2.31.0); CVE-2023-32681 remains REACHABLE and AFFECTED.",
  },
  {
    id: "go-yaml-v3",
    packageName: "gopkg.in/yaml",
    currentVersion: "v2.4.0",
    proposedVersion: "v3.0.1",
    cveId: "CVE-2022-28948",
    callerLabel: "ParseHandler",
    targetLabel: "yaml.Unmarshal",
    osvOutcome: "resolved_in_advisory_ranges",
    impactedCallSites: [
      "main.ParseConfigHandler -> go func() -> gopkg.in/yaml.v2.Unmarshal",
    ],
    compatibilityChecks: [
      {
        check: "OSV Range & Major Path Check",
        result: "static_signature_preserved",
        detail: "yaml.v3@v3.0.1 mitigates CVE-2022-28948 alias exhaustion when strict decoder limits apply.",
      },
      {
        check: "Go Import Path & Strict Struct Semantics",
        result: "requires_isolated_suite",
        detail: "Status: pending_isolated_test_verification — major path moves from gopkg.in/yaml.v2 to gopkg.in/yaml.v3; duplicate key handling tightens.",
      },
    ],
    uncertaintyNote:
      "Moving from yaml.v2 to yaml.v3 fixes the advisory range but breaks unupdated import paths and strict YAML unmarshaling rules unless verified with `go test ./...`.",
  },
];

export interface ContinuousDriftEvent {
  readonly id: string;
  readonly timestamp: string;
  readonly triggerType:
  | "advisory_drift"
  | "source_snapshot_drift"
  | "sbom_dependency_drift"
  | "deployment_config_drift";
  readonly title: string;
  readonly summary: string;
  readonly enginesToRerun: readonly string[];
  readonly previousVexState: string;
  readonly updatedVexState: string;
  readonly vexRevision: string;
}

export const SIMULATED_CONTINUOUS_EVENTS: readonly ContinuousDriftEvent[] = [
  {
    id: "evt-1",
    timestamp: "T+00:00 · Baseline",
    triggerType: "sbom_dependency_drift",
    title: "Initial Assessment Recorded",
    summary:
      "SBOM discovered requests@2.28.1; Python AST call path traced from FastAPI route to requests.get.",
    enginesToRerun: ["discovery", "intelligence", "reachability", "attack_path", "risk", "openvex"],
    previousVexState: "none",
    updatedVexState: "affected (OpenVEX v1)",
    vexRevision: "v1",
  },
  {
    id: "evt-2",
    timestamp: "T+02:14 · Code Commit",
    triggerType: "source_snapshot_drift",
    title: "Source Snapshot Hash Changed (PR #412)",
    summary:
      "PythonSourceDiscovery SHA-256 mismatch detected; endpoint calls refactored behind allowlisted internal proxy helper.",
    enginesToRerun: ["reachability", "attack_path", "risk", "openvex"],
    previousVexState: "affected (v1)",
    updatedVexState: "under_investigation (v2)",
    vexRevision: "v2",
  },
  {
    id: "evt-3",
    timestamp: "T+04:05 · Deployment",
    triggerType: "deployment_config_drift",
    title: "Kubernetes Ingress & Auth Policy Updated",
    summary:
      "Service exposure changed from public Ingress to cluster-internal mTLS service with JWT Depends barrier; priority risk recomputed without re-parsing vendor ASTs.",
    enginesToRerun: ["attack_path", "risk", "openvex"],
    previousVexState: "under_investigation (v2 · P1)",
    updatedVexState: "under_investigation (v3 · P3)",
    vexRevision: "v3",
  },
  {
    id: "evt-4",
    timestamp: "T+05:40 · Advisory Feed",
    triggerType: "advisory_drift",
    title: "New Advisory Published (CVE-2026-XXXX sample)",
    summary:
      "Scheduled advisory check detects newly modified OSV range touching existing transitive dependency without re-scanning full filesystem.",
    enginesToRerun: ["intelligence", "ai_intelligence", "reachability", "risk", "openvex"],
    previousVexState: "under_investigation (v3)",
    updatedVexState: "reassessment_required",
    vexRevision: "v3 -> v4 pending",
  },
  {
    id: "evt-5",
    timestamp: "T+06:10 · Dependency Bump",
    triggerType: "sbom_dependency_drift",
    title: "Package Upgraded to Fixed Release",
    summary:
      "SBOM updated to requests@2.31.0; What-If projection confirmed fixed range and isolated CI test pass promotes fixed OpenVEX v4.",
    enginesToRerun: ["discovery", "intelligence", "reachability", "risk", "openvex"],
    previousVexState: "reassessment_required",
    updatedVexState: "fixed (OpenVEX v4)",
    vexRevision: "v4",
  },
];
