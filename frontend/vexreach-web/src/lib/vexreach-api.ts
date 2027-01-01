import { SITE_CONFIG } from "@/config/site";

export interface BackendHealthStatus {
  readonly connected: boolean;
  readonly mode: "live_backend" | "standalone_simulated";
  readonly baseUrl: string | null;
  readonly version: string | null;
  readonly apiVersion: string | null;
  readonly errorDetail?: string;
}

export interface LiveAssessmentSummary {
  readonly assessment_id: string;
  readonly target_path: string;
  readonly scan_status: string;
  readonly sbom_completeness: string;
  readonly packages_count: number;
  readonly vulnerabilities_count: number;
  readonly has_reachability: boolean;
  readonly has_risk: boolean;
  readonly has_openvex: boolean;
}

export interface LiveIntegrationItem {
  readonly integration_id: string;
  readonly name: string;
  readonly category: string;
  readonly enabled: boolean;
  readonly configured: boolean;
  readonly permission_boundary: string;
}

export interface LiveVulnerabilityItem {
  readonly vulnerability_id: string;
  readonly package_name: string;
  readonly package_version: string | null;
  readonly severity: string;
  readonly vulnerable_dependency_detected: boolean;
  readonly candidate_symbol_identified: boolean;
  readonly static_path_identified: boolean | null;
  readonly reachability_state: string | null;
  readonly runtime_execution_observed: boolean | null;
  readonly exploitability_established: boolean;
  readonly contextual_risk_score: number | null;
  readonly openvex_status: string | null;
}

/** GET /readyz body (200 ready, 503 degraded). */
export interface BackendReadiness {
  readonly status: string;
  readonly storage_writable: boolean;
  readonly output_dir_accessible: boolean;
  readonly checks: Readonly<Record<string, boolean>>;
}

/** The fields of GET /api/v1/assessments/{id}/policy-evaluation the page shows. */
export interface LivePolicySummary {
  readonly assessment_id: string;
  readonly schema_valid: boolean;
  readonly status_counts: Readonly<Record<string, number>>;
  readonly decisions_count: number;
  readonly warnings_count: number;
}

export const SIMULATED_INTEGRATION_FALLBACK: readonly LiveIntegrationItem[] = [
  {
    integration_id: "trivy",
    name: "Trivy Scanner",
    category: "scanner",
    enabled: true,
    configured: false,
    permission_boundary: "Read-only filesystem scan; shell=False; bounded JSON output.",
  },
  {
    integration_id: "go_static_analyzer",
    name: "Go AST Static Reachability Analyzer",
    category: "scanner",
    enabled: true,
    configured: true,
    permission_boundary: "Read-only Go AST parsing via shell=False; zero target execution.",
  },
  {
    integration_id: "osv_dev",
    name: "OSV.dev API v1",
    category: "vulnerability_intelligence",
    enabled: true,
    configured: true,
    permission_boundary: "Unauthenticated read-only batch/advisory queries + SQLite cache.",
  },
  {
    integration_id: "epss_and_kev",
    name: "FIRST EPSS & CISA KEV",
    category: "threat_intelligence",
    enabled: true,
    configured: true,
    permission_boundary: "Priority enrichment feeds; never asserts practical exploitability.",
  },
];

/** Same-origin proxy (src/app/api/vexreach) that forwards read-only calls to FastAPI. */
const PROXY = "/api/vexreach";

function standalone(baseUrl: string | null, errorDetail?: string) {
  return {
    health: {
      connected: false,
      mode: "standalone_simulated" as const,
      baseUrl,
      version: null,
      apiVersion: null,
      ...(errorDetail ? { errorDetail } : {}),
    },
    assessments: [] as LiveAssessmentSummary[],
    integrations: [...SIMULATED_INTEGRATION_FALLBACK],
    sampleFindings: [] as LiveVulnerabilityItem[],
    readiness: null as BackendReadiness | null,
    policy: null as LivePolicySummary | null,
  };
}

export async function probeVexReachBackend(): Promise<{
  health: BackendHealthStatus;
  assessments: LiveAssessmentSummary[];
  integrations: LiveIntegrationItem[];
  sampleFindings: LiveVulnerabilityItem[];
  readiness: BackendReadiness | null;
  policy: LivePolicySummary | null;
}> {
  let baseUrl: string | null = SITE_CONFIG.apiBaseUrl;
  try {
    const healthRes = await fetch(`${PROXY}/healthz`, {
      signal: AbortSignal.timeout(6000),
      cache: "no-store",
    });
    baseUrl = healthRes.headers.get("x-vexreach-backend") ?? baseUrl;

    if (healthRes.status === 503) {
      return standalone(null);
    }
    if (!healthRes.ok) {
      return standalone(
        baseUrl,
        healthRes.status === 502
          ? `Backend configured at ${baseUrl ?? "VEXREACH_API_BASE_URL"} but unreachable from the web server.`
          : `HTTP ${healthRes.status} from /healthz`,
      );
    }
    const healthJson = (await healthRes.json()) as {
      status: string;
      version: string;
      api_version: string;
    };

    const [assessRes, integRes, readyRes] = await Promise.all([
      fetch(`${PROXY}/api/v1/assessments?limit=5`, { cache: "no-store" }),
      fetch(`${PROXY}/api/v1/integrations`, { cache: "no-store" }),
      // 200 = ready, 503 = degraded; both carry the same JSON body.
      fetch(`${PROXY}/readyz`, { cache: "no-store" }),
    ]);

    let readiness: BackendReadiness | null = null;
    if (readyRes.status === 200 || readyRes.status === 503) {
      try {
        readiness = (await readyRes.json()) as BackendReadiness;
      } catch {
        readiness = null;
      }
    }

    const assessmentsData = assessRes.ok
      ? ((await assessRes.json()) as { items?: LiveAssessmentSummary[] }).items ?? []
      : [];
    const integrationsData = integRes.ok
      ? ((await integRes.json()) as LiveIntegrationItem[])
      : [...SIMULATED_INTEGRATION_FALLBACK];

    let sampleFindings: LiveVulnerabilityItem[] = [];
    let policy: LivePolicySummary | null = null;
    if (assessmentsData.length > 0) {
      const latest = encodeURIComponent(assessmentsData[0].assessment_id);
      const [fRes, pRes] = await Promise.all([
        fetch(`${PROXY}/api/v1/assessments/${latest}/vulnerabilities?limit=6`, {
          cache: "no-store",
        }),
        fetch(`${PROXY}/api/v1/assessments/${latest}/policy-evaluation`, {
          cache: "no-store",
        }),
      ]);
      if (fRes.ok) {
        sampleFindings =
          ((await fRes.json()) as { items?: LiveVulnerabilityItem[] }).items ?? [];
      }
      // 404 = no OpenVEX report emitted for this assessment yet; show nothing rather than guess.
      if (pRes.ok) {
        const p = (await pRes.json()) as {
          schema_valid?: boolean;
          status_counts?: Record<string, number>;
          decisions?: unknown[];
          warnings?: unknown[];
        };
        policy = {
          assessment_id: assessmentsData[0].assessment_id,
          schema_valid: Boolean(p.schema_valid),
          status_counts: p.status_counts ?? {},
          decisions_count: p.decisions?.length ?? 0,
          warnings_count: p.warnings?.length ?? 0,
        };
      }
    }

    const authNote =
      assessRes.status === 401 || assessRes.status === 403
        ? "Backend requires an API token: set VEXREACH_API_TOKEN (server-side, viewer role) on the web deployment."
        : undefined;

    return {
      health: {
        connected: true,
        mode: "live_backend",
        baseUrl,
        version: healthJson.version,
        apiVersion: healthJson.api_version,
        ...(authNote ? { errorDetail: authNote } : {}),
      },
      assessments: assessmentsData,
      integrations: integrationsData,
      sampleFindings,
      readiness,
      policy,
    };
  } catch (err) {
    return standalone(
      baseUrl,
      err instanceof Error
        ? err.message
        : "Backend unavailable; displaying standalone simulated mode.",
    );
  }
}
