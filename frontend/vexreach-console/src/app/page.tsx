import Link from "next/link";
import { apiGet } from "@/lib/backend";
import { first, formatDate, pick, toOffset } from "@/lib/format";
import type {
  AssessmentSummaryItem,
  HealthResponse,
  IntegrationDescriptor,
  Paginated,
  ReadinessResponse,
} from "@/lib/types";
import { ApiError, Card, Empty, Pager, Pill, td, th } from "@/components/ui";

export const dynamic = "force-dynamic";

const PAGE = 20;
const SCAN_STATUSES = ["completed", "partial", "failed"] as const;

type SP = Promise<Record<string, string | string[] | undefined>>;

export default async function OverviewPage({ searchParams }: { searchParams: SP }) {
  const sp = await searchParams;
  const offset = toOffset(sp.offset);
  const scanStatus = pick(sp.scan_status, SCAN_STATUSES);

  const [health, ready, assessments, integrations] = await Promise.all([
    apiGet<HealthResponse>("healthz"),
    apiGet<ReadinessResponse>("readyz"),
    apiGet<Paginated<AssessmentSummaryItem>>("api/v1/assessments", {
      limit: PAGE,
      offset,
      scan_status: scanStatus,
    }),
    apiGet<IntegrationDescriptor[]>("api/v1/integrations"),
  ]);

  // /readyz answers 503 with the same body when degraded.
  const readiness: ReadinessResponse | null = ready.ok
    ? ready.data
    : ready.reason === "http" && ready.status === 503
      ? (ready.body as ReadinessResponse)
      : null;

  const pageHref = (o: number) => {
    const q = new URLSearchParams();
    if (scanStatus) q.set("scan_status", scanStatus);
    if (o) q.set("offset", String(o));
    const s = q.toString();
    return s ? `/?${s}` : "/";
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-3">
        <Card title="Backend">
          {health.ok ? (
            <dl className="space-y-1.5 text-sm">
              <div className="flex justify-between">
                <dt className="text-slate-500">Status</dt>
                <dd><Pill value="ok" /></dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Version</dt>
                <dd className="font-mono text-xs">{health.data.version}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">API</dt>
                <dd className="font-mono text-xs">{health.data.api_version}</dd>
              </div>
            </dl>
          ) : (
            <ApiError result={health} what="backend health" />
          )}
        </Card>
        <Card title="Readiness">
          {readiness ? (
            <dl className="space-y-1.5 text-sm">
              <div className="flex justify-between">
                <dt className="text-slate-500">Overall</dt>
                <dd><Pill value={readiness.status} /></dd>
              </div>
              {Object.entries(readiness.checks).map(([k, v]) => (
                <div key={k} className="flex justify-between">
                  <dt className="text-slate-500">{k.replace(/_/g, " ")}</dt>
                  <dd><Pill value={v ? "ok" : "failed"} /></dd>
                </div>
              ))}
            </dl>
          ) : !ready.ok ? (
            <ApiError result={ready} what="readiness" />
          ) : null}
        </Card>
        <Card title="Integrations">
          {integrations.ok ? (
            integrations.data.length ? (
              <ul className="space-y-1.5 text-sm">
                {integrations.data.map((i) => (
                  <li key={i.integration_id} title={i.permission_boundary}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-slate-300">{i.name}</span>
                      <Pill
                        value={!i.enabled ? "disabled" : i.configured ? "configured" : "not configured"}
                        tone={!i.enabled ? "muted" : i.configured ? "good" : "warn"}
                      />
                    </div>
                    {i.enabled && !i.configured && i.missing_requirements?.length ? (
                      <p className="mt-0.5 text-[11px] text-slate-500">{i.missing_requirements.join("; ")}</p>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <Empty>No integrations registered.</Empty>
            )
          ) : (
            <ApiError result={integrations} what="integrations" />
          )}
        </Card>
      </div>

      <Card
        title="Assessments"
        actions={
          <form className="flex items-center gap-2 text-xs" action="/">
            <select name="scan_status" defaultValue={scanStatus ?? ""}>
              <option value="">All scan statuses</option>
              {SCAN_STATUSES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <button className="rounded-md border border-navy-700 px-3 py-1.5 hover:border-signal-blue hover:text-signal-blue">
              Filter
            </button>
          </form>
        }
      >
        {assessments.ok ? (
          assessments.data.items.length ? (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="border-b border-navy-800">
                    <tr>
                      <th className={th}>Assessment</th>
                      <th className={th}>Target</th>
                      <th className={th}>Scan</th>
                      <th className={th}>SBOM</th>
                      <th className={`${th} text-right`}>Packages</th>
                      <th className={`${th} text-right`}>Vulns</th>
                      <th className={th}>Stages</th>
                      <th className={th}>Started</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/70">
                    {assessments.data.items.map((a) => (
                      <tr key={a.assessment_id} className="hover:bg-navy-900/60">
                        <td className={td}>
                          <Link
                            href={`/assessments/${encodeURIComponent(a.assessment_id)}`}
                            className="font-mono text-xs text-signal-blue hover:underline"
                          >
                            {a.assessment_id}
                          </Link>
                        </td>
                        <td className={`${td} max-w-xs truncate font-mono text-xs text-slate-400`} title={a.target_path}>
                          {a.target_path}
                        </td>
                        <td className={td}><Pill value={a.scan_status} /></td>
                        <td className={td}><Pill value={a.sbom_completeness} /></td>
                        <td className={`${td} text-right tabular-nums`}>{a.packages_count}</td>
                        <td className={`${td} text-right tabular-nums`}>{a.vulnerabilities_count}</td>
                        <td className={td}>
                          <StageFlags a={a} />
                        </td>
                        <td className={`${td} whitespace-nowrap text-xs text-slate-500`}>{formatDate(a.scan_started_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager total={assessments.data.total} limit={PAGE} offset={offset} href={pageHref} />
            </>
          ) : assessments.data.total > 0 ? (
            <Empty>
              No assessments on this page.{" "}
              <Link href={pageHref(0)} className="text-signal-blue hover:underline">Back to the first page</Link>
            </Empty>
          ) : (
            <Empty>
              No assessments{first(sp.scan_status) ? " match this filter" : " yet"}.{" "}
              <Link href="/new" className="text-signal-blue hover:underline">Start one</Link> or run{" "}
              <code className="font-mono text-xs">vexreach</code> from the CLI.
            </Empty>
          )
        ) : (
          <ApiError result={assessments} what="assessments" />
        )}
      </Card>
    </div>
  );
}

function StageFlags({ a }: { a: AssessmentSummaryItem }) {
  const stages: [string, boolean][] = [
    ["intel", a.has_intelligence],
    ["reach", a.has_reachability],
    ["paths", a.has_attack_paths],
    ["risk", a.has_risk],
    ["vex", a.has_openvex],
  ];
  return (
    <span className="flex flex-wrap gap-1">
      {stages.map(([label, on]) => (
        <span
          key={label}
          title={`${label}: ${on ? "done" : "not run"}`}
          aria-label={`${label}: ${on ? "done" : "not run"}`}
          className={`rounded px-1 font-mono text-[10px] ${on ? "bg-signal-blue/15 text-signal-blue" : "bg-navy-800 text-slate-600"}`}
        >
          {label}
        </span>
      ))}
    </span>
  );
}
