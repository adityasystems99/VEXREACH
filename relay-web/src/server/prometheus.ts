/**
 * Server-only Prometheus reader for the Private Relay protocol pages.
 *
 * Reads RELAY_PROMETHEUS_URL (for example http://127.0.0.1:9090 after
 * `kubectl -n private-relay port-forward svc/prometheus 9090:9090`).
 * Relay metrics carry only bounded labels (role, node, reason): no client IPs,
 * destinations, payloads or circuit identifiers are ever returned.
 */

export const RELAY_JOBS = ["entry", "middle", "exit"] as const;
const UP_QUERY = 'up{job=~"private-relay-(entry|middle|exit)"}';
const TIMEOUT_MS = 3_000;

export type RelayRole = (typeof RELAY_JOBS)[number];

interface VectorSample {
  metric: Record<string, string>;
  value: [number, string];
}

export class PrometheusNotConfigured extends Error {}

export function prometheusBase(): URL | null {
  const raw = (process.env.RELAY_PROMETHEUS_URL ?? "").trim();
  if (!raw) return null;
  try {
    const url = new URL(raw.endsWith("/") ? raw : `${raw}/`);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export async function instantQuery(expr: string): Promise<VectorSample[]> {
  const base = prometheusBase();
  if (!base) throw new PrometheusNotConfigured();
  const url = new URL("api/v1/query", base);
  url.searchParams.set("query", expr);
  const res = await fetch(url, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Prometheus HTTP ${res.status}`);
  const body = (await res.json()) as {
    status: string;
    data?: { resultType: string; result: VectorSample[] };
  };
  if (body.status !== "success" || body.data?.resultType !== "vector") {
    throw new Error("Unexpected Prometheus response");
  }
  return body.data.result;
}

/** Up/down per relay role; a role with no scrape target counts as down. */
export async function relayTargets(): Promise<Record<RelayRole, boolean>> {
  const samples = await instantQuery(UP_QUERY);
  const state = { entry: false, middle: false, exit: false };
  for (const s of samples) {
    const role = s.metric.job?.replace("private-relay-", "") as RelayRole;
    if (role in state) state[role] = s.value[1] === "1";
  }
  return state;
}

export function scalar(samples: VectorSample[]): number | null {
  if (samples.length === 0) return null;
  const v = Number(samples[0].value[1]);
  return Number.isFinite(v) ? v : null;
}
