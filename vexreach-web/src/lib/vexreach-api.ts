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
  };
}

export async function probeVexReachBackend(): Promise<{
  health: BackendHealthStatus;
  assessments: LiveAssessmentSummary[];
  integrations: LiveIntegrationItem[];
  sampleFindings: LiveVulnerabilityItem[];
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
          ? `Backend configured at ${baseUrl ?? "VEXREACH_API_BASE_URL"} but unreachable; is uvicorn running?`
          : `HTTP ${healthRes.status} from /healthz`,
      );
    }
    const healthJson = (await healthRes.json()) as {
      status: string;
      version: string;
      api_version: string;
    };

    const [assessRes, integRes] = await Promise.all([
      fetch(`${PROXY}/api/v1/assessments?limit=5`, { cache: "no-store" }),
      fetch(`${PROXY}/api/v1/integrations`, { cache: "no-store" }),
    ]);

    const assessmentsData = assessRes.ok
      ? ((await assessRes.json()) as { items?: LiveAssessmentSummary[] }).items ?? []
      : [];
    const integrationsData = integRes.ok
      ? ((await integRes.json()) as LiveIntegrationItem[])
      : [...SIMULATED_INTEGRATION_FALLBACK];

    let sampleFindings: LiveVulnerabilityItem[] = [];
    if (assessmentsData.length > 0) {
      const fRes = await fetch(
        `${PROXY}/api/v1/assessments/${encodeURIComponent(assessmentsData[0].assessment_id)}/vulnerabilities?limit=6`,
        { cache: "no-store" },
      );
      if (fRes.ok) {
        sampleFindings =
          ((await fRes.json()) as { items?: LiveVulnerabilityItem[] }).items ?? [];
      }
    }

    const authNote =
      assessRes.status === 401 || assessRes.status === 403
        ? "Backend requires an API token: set VEXREACH_API_TOKEN (server-side) in .env.local."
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
