export type VexSceneId =
  | "discovery"
  | "dependency-graph"
  | "attack-path"
  | "evidence"
  | "what-if"
  | "continuous";

export interface VexScene {
  readonly index: number;
  readonly id: VexSceneId;
  readonly code: string;
  readonly label: string;
  readonly headline: string;
  readonly body: string;
  readonly securityInvariant: string;
  readonly anchor: number;
}

export const VEX_SCENES: readonly VexScene[] = [
  {
    index: 0,
    id: "discovery",
    code: "01 // DISCOVERY",
    label: "Discovery",
    headline: "A vulnerability exists. But can it reach you?",
    body: "Trivy scans the workspace and normalizes CycloneDX SBOM components and CVEs into canonical records. Presence in a manifest starts the investigation—it is never treated as proof of exposure.",
    securityInvariant: "Package Presence ≠ Reachability",
    anchor: 0.04,
  },
  {
    index: 1,
    id: "dependency-graph",
    code: "02 // DEPENDENCY GRAPH",
    label: "Dependency Graph",
    headline: "Detection is only the beginning.",
    body: "OSV.dev advisory ranges, alias identifiers, direct vs. transitive scopes, and candidate vulnerable functions align onto one living dependency graph.",
    securityInvariant: "Correlated Intelligence + Version Bounds",
    anchor: 0.22,
  },
  {
    index: 2,
    id: "attack-path",
    code: "03 // ATTACK PATH",
    label: "Attack Path Intelligence",
    headline: "Trace what an attacker could reach.",
    body: "Python and Go AST call graphs trace from HTTP handlers and CLI entry points down to candidate symbols while tracking auth barriers and conservative taint flow.",
    securityInvariant: "Static Path ≠ Practical Exploitability",
    anchor: 0.42,
  },
  {
    index: 3,
    id: "evidence",
    code: "04 // EVIDENCE INTELLIGENCE",
    label: "Evidence Intelligence",
    headline: "Possibility is not proof. Evidence matters.",
    body: "Static call graphs, runtime observations, dynamic construct warnings (getattr / reflect), and deployment context converge inside a fail-closed policy evaluator.",
    securityInvariant: "Unobserved at Runtime ≠ Unreachable",
    anchor: 0.62,
  },
  {
    index: 4,
    id: "what-if",
    code: "05 // WHAT-IF SIMULATOR",
    label: "What-if Security Simulator",
    headline: "Test the fix before trusting it.",
    body: "Evaluate target dependency upgrades against OSV ranges and call-graph usage before merging—marking API compatibility pending isolated test verification.",
    securityInvariant: "Version Range Check + Test Gate",
    anchor: 0.80,
  },
  {
    index: 5,
    id: "continuous",
    code: "06 // CONTINUOUS INTELLIGENCE",
    label: "Continuous Evidence",
    headline: "Security decisions that evolve with your software.",
    body: "Source snapshot SHA-256 drift, SBOM package changes, or newly published CVEs selectively invalidate affected engines and advance monotonic OpenVEX 0.2.0 revisions.",
    securityInvariant: "Auditable Monotonic OpenVEX 0.2.0",
    anchor: 0.96,
  },
] as const;
