/** Response shapes of the VEXReach FastAPI v1 backend (apps/api/schemas.py). */

export interface HealthResponse {
  status: "ok";
  service: string;
  version: string;
  api_version: string;
}

export interface ReadinessResponse {
  status: "ready" | "degraded";
  storage_writable: boolean;
  output_dir_accessible: boolean;
  checks: Record<string, boolean>;
}

export interface AssessmentSummaryItem {
  assessment_id: string;
  target_path: string;
  scan_status: string;
  sbom_completeness: string;
  packages_count: number;
  vulnerabilities_count: number;
  has_intelligence: boolean;
  has_reachability: boolean;
  has_attack_paths: boolean;
  has_risk: boolean;
  has_openvex: boolean;
  scan_started_at: string;
  scan_completed_at: string | null;
}

export interface Paginated<T> {
  total: number;
  limit: number;
  offset: number;
  items: T[];
}

export interface VulnerabilityView {
  vulnerability_id: string;
  canonical_id: string;
  aliases: string[];
  package_id: string;
  package_name: string;
  package_version: string | null;
  ecosystem: string;
  severity: string;
  fixed_versions: string[];
  vulnerable_dependency_detected: boolean;
  candidate_symbol_identified: boolean;
  candidate_symbols: string[];
  static_path_identified: boolean | null;
  reachability_state: string | null;
  runtime_execution_observed: boolean | null;
  analysis_incomplete: boolean;
  evidence_insufficient: boolean;
  exploitability_established: boolean;
  attack_surface: string | null;
  data_flow_status: string | null;
  contextual_risk_score: number | null;
  risk_priority_tier: string | null;
  openvex_status: string | null;
  openvex_justification: string | null;
}

export interface PackageRecord {
  package_id: string;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  dependency_scope: string;
  source_metadata: Record<string, unknown>;
}

export interface IntegrationDescriptor {
  integration_id: string;
  name: string;
  category: string;
  enabled: boolean;
  configured: boolean;
  permission_boundary: string;
  missing_requirements?: string[];
}

export interface EvidenceArtifactsResponse {
  assessment_id: string;
  assessment_dir: string;
  evidence_hashes: Record<string, string>;
  provenance: Record<string, unknown> | null;
}

export interface JobStatusResponse {
  job_id: string;
  assessment_id: string | null;
  target_path: string;
  status: "queued" | "running" | "completed" | "failed";
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
}

/** The full DiscoveryResult is large; the console reads only these fields from it. */
export interface AssessmentDetail {
  assessment_id: string;
  target?: { target_path?: string; target_type?: string };
  scan_metadata?: {
    scan_status?: string;
    scan_started_at?: string;
    scan_completed_at?: string | null;
    warnings?: string[];
    errors?: string[];
  };
  warnings?: string[];
  errors?: string[];
  sbom?: { completeness_status?: string };
  packages?: unknown[];
  vulnerabilities?: unknown[];
  intelligence?: unknown;
  reachability?: unknown;
  attack_paths?: unknown;
  risk_assessment?: unknown;
  policy_evaluation?: unknown;
}

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"] as const;

export const REACHABILITY_STATES = [
  "reachable",
  "no_path_within_supported_subset",
  "unresolved",
  "analysis_incomplete",
  "missing_candidate_symbols",
  "target_symbol_not_found",
] as const;

export const OPENVEX_STATUSES = [
  "affected",
  "not_affected",
  "fixed",
  "under_investigation",
] as const;
