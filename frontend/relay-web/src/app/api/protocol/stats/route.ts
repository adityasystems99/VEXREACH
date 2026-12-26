import { NextResponse } from "next/server";
import {
  PrometheusNotConfigured,
  RELAY_JOBS,
  instantQuery,
  relayTargets,
  scalar,
} from "@/server/prometheus";

export const dynamic = "force-dynamic";

const noStore = { "cache-control": "no-store" };
const P50 =
  "histogram_quantile(0.5, sum by (le) (rate(private_relay_request_duration_seconds_bucket[15m])))";
const CIRCUITS = "sum(private_relay_active_circuits)";

export async function GET() {
  try {
    const [targets, p50, circuits] = await Promise.all([
      relayTargets(),
      instantQuery(P50).then(scalar),
      instantQuery(CIRCUITS).then(scalar),
    ]);
    const upCount = RELAY_JOBS.filter((r) => targets[r]).length;
    return NextResponse.json(
      {
        sourceNote: `Live from the local Prometheus at ${new Date().toISOString()}. Relay metrics carry no client IPs, destinations or payloads. Local single-cluster observations, not benchmarks.`,
        sampleNodesObserved: `${upCount}/3 relay targets up${circuits === null ? "" : ` · ${Math.round(circuits)} active circuits`}`,
        configuredHopModel: "Fixed three hops: Entry → Middle → Exit",
        medianRelayOverheadLabel:
          p50 === null ? "No requests in the last 15 min" : `${(p50 * 1000).toFixed(1)} ms p50 request time (last 15 min, local)`,
        regionsRepresented: "Single local kind cluster",
      },
      { headers: noStore },
    );
  } catch (err) {
    if (err instanceof PrometheusNotConfigured) {
      return NextResponse.json({ error_code: "PROMETHEUS_NOT_CONFIGURED" }, { status: 503, headers: noStore });
    }
    return NextResponse.json({ error_code: "PROMETHEUS_UNREACHABLE" }, { status: 502, headers: noStore });
  }
}
