import { NextResponse } from "next/server";
import { PrometheusNotConfigured, RELAY_JOBS, relayTargets } from "@/server/prometheus";

export const dynamic = "force-dynamic";

const noStore = { "cache-control": "no-store" };

export async function GET() {
  try {
    const targets = await relayTargets();
    const upCount = RELAY_JOBS.filter((r) => targets[r]).length;
    return NextResponse.json(
      {
        state: upCount === 3 ? "healthy" : upCount === 0 ? "offline" : "degraded",
        heartbeatTimestamp: new Date().toISOString(),
        relayDirectoryStatus: RELAY_JOBS.map((r) => `${r} ${targets[r] ? "up" : "down"}`).join(" · "),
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
