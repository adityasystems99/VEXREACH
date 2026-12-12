import { PROTOCOL_ENV } from "@/config/protocol";

export interface ProtocolStatistics {
  readonly source: "mock_demo" | "live_api";
  readonly sourceNote: string;
  readonly sampleNodesObserved: string;
  readonly configuredHopModel: string;
  readonly medianRelayOverheadLabel: string;
  readonly regionsRepresented: string;
}

export interface NetworkHealthStatus {
  readonly source: "mock_demo" | "live_api";
  readonly state: "simulated_nominal" | "healthy" | "degraded" | "offline";
  readonly heartbeatTimestamp: string;
  readonly relayDirectoryStatus: string;
}

export interface RelayParticipationSpec {
  readonly roleName: string;
  readonly responsibility: string;
  readonly minimumRequirements: readonly string[];
  readonly trustBoundaryNote: string;
}

export interface ProtocolSpecParameter {
  readonly key: string;
  readonly category: "Routing" | "Identity Separation" | "Telemetry" | "Cryptography (Pending)";
  readonly configuredValue: string;
  readonly mutableBySpec: boolean;
  readonly rationale: string;
}

const MOCK_STATISTICS: ProtocolStatistics = {
  source: "mock_demo",
  sourceNote:
    "Illustrative placeholder values only. No live network telemetry is implied until NEXT_PUBLIC_RELAY_API_BASE_URL is configured.",
  sampleNodesObserved: "128 (simulated mesh)",
  configuredHopModel: "Multi-hop configurable (N >= 2)",
  medianRelayOverheadLabel: "Configurable latency budget",
  regionsRepresented: "Multi-zone topology (draft)",
};

const MOCK_HEALTH: NetworkHealthStatus = {
  source: "mock_demo",
  state: "simulated_nominal",
  heartbeatTimestamp: "Local simulated snapshot",
  relayDirectoryStatus: "Standalone mock adapter active — backend independent",
};

export const DRAFT_SPEC_PARAMETERS: readonly ProtocolSpecParameter[] = [
  {
    key: "hop_topology",
    category: "Routing",
    configuredValue: "Variable multi-hop separation (first hop blind to egress)",
    mutableBySpec: true,
    rationale:
      "First-hop relay sees source network edge without seeing final destination or payload body.",
  },
  {
    key: "identity_decoupling",
    category: "Identity Separation",
    configuredValue: "Per-hop forward context rotation",
    mutableBySpec: true,
    rationale:
      "Prevents correlation between origin transport address and destination endpoint within a single operator domain.",
  },
  {
    key: "cryptographic_envelope",
    category: "Cryptography (Pending)",
    configuredValue: "Configurable AEAD / asymmetric handshake slot (TBD by formal spec)",
    mutableBySpec: true,
    rationale:
      "Exact curve, key schedule, and forward-secrecy epoch interval will bind here once the specification freezes.",
  },
  {
    key: "telemetry_retention",
    category: "Telemetry",
    configuredValue: "Minimal ephemeral metrics; origin identifiers unlogged",
    mutableBySpec: true,
    rationale:
      "Supports availability monitoring without constructing replayable routing transcripts.",
  },
];

export const RELAY_ROLES: readonly RelayParticipationSpec[] = [
  {
    roleName: "First-Hop / Entry Relay",
    responsibility:
      "Receives client connection and forwards encapsulated payload only toward the next authorized relay hop.",
    minimumRequirements: [
      "Stable public ingress socket with configurable bandwidth ceiling",
      "Isolated execution environment with ephemeral routing state",
      "Strict non-retention of client timing correlations",
    ],
    trustBoundaryNote:
      "Knows upstream network peer only; cannot inspect inner destination headers.",
  },
  {
    roleName: "Transit / Mix Hop",
    responsibility:
      "Strips one forwarding layer and forwards downstream along an independent network path.",
    minimumRequirements: [
      "Deterministic packet framing & bounded memory queue",
      "Automated key rotation aligned to protocol epoch configuration",
    ],
    trustBoundaryNote:
      "Holds neither original sender address nor final egress context.",
  },
  {
    roleName: "Egress / Exit Gate (Opt-In)",
    responsibility:
      "Completes delivery only where operators explicitly configure permitted outbound policies.",
    minimumRequirements: [
      "Explicit operator allowlist/policy declaration",
      "Independent abuse & rate-governance controls",
    ],
    trustBoundaryNote:
      "Observes destination only; isolated from origin by preceding hops.",
  },
];

/**
 * External API if NEXT_PUBLIC_RELAY_API_BASE_URL is set; otherwise this app's own
 * server routes (src/app/api/protocol/*), which read the local Prometheus when
 * RELAY_PROMETHEUS_URL is configured and answer 503 when it is not.
 */
function protocolEndpoint(name: "stats" | "health"): string {
  return PROTOCOL_ENV.backendBaseUrl
    ? `${PROTOCOL_ENV.backendBaseUrl}/v1/protocol/${name}`
    : `/api/protocol/${name}`;
}

async function getJson<T>(name: "stats" | "health"): Promise<{ status: number; data?: T }> {
  const res = await fetch(protocolEndpoint(name), {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal: AbortSignal.timeout(6000),
  });
  return res.ok ? { status: res.status, data: (await res.json()) as T } : { status: res.status };
}

export async function fetchProtocolStatistics(): Promise<ProtocolStatistics> {
  try {
    const { status, data } = await getJson<Partial<ProtocolStatistics>>("stats");
    if (!data) {
      return status === 502
        ? { ...MOCK_STATISTICS, sourceNote: "Prometheus is configured but unreachable; showing placeholder values." }
        : MOCK_STATISTICS;
    }
    return { ...MOCK_STATISTICS, ...data, source: "live_api" };
  } catch {
    return MOCK_STATISTICS;
  }
}

export async function fetchNetworkHealth(): Promise<NetworkHealthStatus> {
  try {
    const { status, data } = await getJson<Partial<NetworkHealthStatus>>("health");
    if (!data) {
      return status === 503 || status === 404 ? MOCK_HEALTH : { ...MOCK_HEALTH, state: "offline" };
    }
    return { ...MOCK_HEALTH, ...data, source: "live_api" };
  } catch {
    return { ...MOCK_HEALTH, state: "offline" };
  }
}
