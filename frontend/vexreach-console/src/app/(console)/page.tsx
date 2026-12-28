import Link from "next/link";
import type { CSSProperties, ReactNode } from "react";
import NeuralScene from "@/components/neural/NeuralScene";
import type { NeuralMood } from "@/components/neural/scene";
import { ApiError, Card, Empty, Pager, Pill, StatusIcon, td, th, type Tone } from "@/components/ui";
import { apiGet, redactPaths, writesEnabled, type ApiResult } from "@/lib/backend";
import {
  asReadiness,
  basename,
  checkLabel,
  computeDashboard,
  dashboardHref,
  formatCount,
  isPageShape,
  matchDisplay,
  relativeTime,
  shortId,
  tableSource,
  WINDOW,
  type DashboardStats,
} from "@/lib/dashboard";
import { formatDate, pick, toOffset } from "@/lib/format";
import type { AssessmentSummaryItem, HealthResponse, IntegrationDescriptor, Paginated } from "@/lib/types";
import { CoverageList, OutcomeBar } from "./_dashboard/charts";
import { AttentionList, FilterChips, StageLegend, StagePipeline, StatusChip } from "./_dashboard/bits";
import { Meter, StatTile } from "./_dashboard/figures";
import { Sparkline } from "./_dashboard/Sparkline";

export const dynamic = "force-dynamic";

const PAGE = 20;
const SCAN_STATUSES = ["completed", "partial", "failed"] as const;
const CORE_ID = "vx-core";

type SP = Promise<Record<string, string | string[] | undefined>>;
type Page = ApiResult<Paginated<AssessmentSummaryItem>>;

const rise = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;

/** A 200 whose body lacks the expected shape is reported as a failure instead of being rendered. */
function shaped<T>(r: ApiResult<unknown>, ok: (body: unknown) => boolean): ApiResult<T> {
  if (!r.ok || ok(r.data)) return r as ApiResult<T>;
  return { ok: false, reason: "http", message: "The backend sent a response the console does not understand." };
}

const isHealth = (b: unknown) => typeof b === "object" && b !== null && typeof (b as HealthResponse).version === "string";

export default async function DashboardPage({ searchParams }: { searchParams: SP }) {
  const sp = await searchParams;
  const offset = toOffset(sp.offset);
  const scanStatus = pick(sp.scan_status, SCAN_STATUSES);
  // A filtered table, or a page beyond the figure window, needs a request of its own:
  // it starts together with the others, not after them.
  const ownPage = Boolean(scanStatus) || offset + PAGE > WINDOW;

  const [healthRes, ready, integrationsRes, recentRes, ownPageRes] = await Promise.all([
    apiGet<unknown>("healthz"),
    apiGet<unknown>("readyz"),
    apiGet<unknown>("api/v1/integrations"),
    // The newest assessments (backend cap: 200) feed every figure on this page.
    apiGet<unknown>("api/v1/assessments", { limit: WINDOW, offset: 0 }),
    ownPage ? apiGet<unknown>("api/v1/assessments", { limit: PAGE, offset, scan_status: scanStatus }) : null,
  ]);
  const health = shaped<HealthResponse>(healthRes, isHealth);
  const integrations = shaped<IntegrationDescriptor[]>(integrationsRes, Array.isArray);
  const recent = shaped<Paginated<AssessmentSummaryItem>>(recentRes, isPageShape);

  // See tableSource: the table's own request, a slice of the window, one more request when
  // the window came back short, or nothing when the failure is already reported above.
  const own: Page | null = ownPageRes ? shaped(ownPageRes, isPageShape) : null;
  const source = tableSource({
    own,
    window: recent.ok ? { ok: true, items: recent.data.items.length, total: recent.data.total } : { ok: false },
    offset,
    pageSize: PAGE,
  });
  let page: Page | null = null;
  if (source === "own" && own) page = own;
  else if (source === "window" && recent.ok)
    page = {
      ok: true,
      status: 200,
      data: { total: recent.data.total, limit: PAGE, offset, items: recent.data.items.slice(offset, offset + PAGE) },
    };
  else if (source === "fetch") page = shaped(await apiGet<unknown>("api/v1/assessments", { limit: PAGE, offset }), isPageShape);

  // /readyz answers 503 with the same body when degraded; any other body means "unknown".
  const readiness = ready.ok
    ? asReadiness(ready.data)
    : ready.reason === "http" && ready.status === 503
      ? asReadiness(ready.body)
      : null;

  const now = Date.now();
  const stats = recent.ok ? computeDashboard(recent.data.items, recent.data.total, now) : null;

  // Unreachable or not configured, as opposed to answering with an error.
  const downReason =
    !health.ok && (health.reason === "unreachable" || health.reason === "not_configured") ? health.reason : null;
  // Down for every request: say so once instead of in every section.
  const backendDown = downReason !== null && !recent.ok && recent.reason === downReason;
  // No assessments at all: the key-figures row already says so, so the table is left out.
  const noAssessments = recent.ok && recent.data.total === 0;

  const mood: NeuralMood = downReason ? "offline" : health.ok && readiness?.status === "ready" ? "calm" : "warn";
  const backendChip: { tone: Tone; value: string } = health.ok
    ? { tone: "good", value: `online · v${health.data.version}` }
    : downReason === "not_configured"
      ? { tone: "bad", value: "not configured" }
      : downReason
        ? { tone: "bad", value: "unreachable" }
        : { tone: "warn", value: health.status ? `error · HTTP ${health.status}` : "error" };
  const core: { tone: Tone; text: string } = downReason
    ? { tone: "bad", text: downReason === "not_configured" ? "backend not configured" : "backend unreachable" }
    : !health.ok
      ? { tone: "warn", text: "backend answered with an error" }
      : readiness?.status === "ready"
        ? { tone: "good", text: "backend ready" }
        : readiness
          ? { tone: "warn", text: "backend degraded" }
          : { tone: "muted", text: "readiness unknown" };

  const enabled = integrations.ok ? integrations.data.filter((i) => i.enabled) : [];
  const configured = enabled.filter((i) => i.configured);
  const checks = readiness ? Object.values(readiness.checks) : [];

  return (
    <>
      <NeuralScene variant="dashboard" anchorId={CORE_ID} mood={mood} />

      <div className="space-y-6">
        {/* ------------------------------------------------------------------ hero */}
        {/* Grid items get min-w-0 throughout: by default a grid column cannot shrink below its
            content's min-content width, and nowrap text (truncated names) would widen the page
            on narrow screens instead of truncating. */}
        <section aria-labelledby="dash-title" className="grid items-center gap-6 pb-2 lg:grid-cols-12 lg:gap-8">
          <div className="min-w-0 lg:col-span-7">
            <p className="vx-rise flex items-center gap-2.5 text-[11px] uppercase tracking-[0.28em] text-accent/80" style={rise(0)}>
              <span className="vx-dot" aria-hidden="true" />
              Operator overview
            </p>
            <h1
              id="dash-title"
              className="vx-rise mt-5 font-display text-[2.5rem] leading-[1.04] tracking-[-0.02em] text-ink sm:text-[3.25rem]"
              style={rise(80)}
            >
              Every path, <span className="vx-gradient-text">in one view.</span>
            </h1>
            <p className="vx-rise mt-4 max-w-xl text-[15px] leading-relaxed text-mist-400" style={rise(160)}>
              Backend health, scan outcomes and pipeline coverage for your latest assessments. Open an assessment for its
              findings, reachability and OpenVEX evidence.
            </p>
            <ul className="vx-rise mt-6 flex flex-wrap gap-2" aria-label="System status" style={rise(240)}>
              <StatusChip tone={backendChip.tone} label="Backend" value={backendChip.value} />
              <StatusChip
                tone={!readiness ? "muted" : readiness.status === "ready" ? "good" : "warn"}
                label="Readiness"
                value={readiness ? `${readiness.status} · ${checks.filter(Boolean).length}/${checks.length} checks` : "unknown"}
              />
              <StatusChip
                tone={!integrations.ok ? "muted" : configured.length === enabled.length ? "good" : "warn"}
                label="Integrations"
                value={integrations.ok ? `${configured.length} of ${enabled.length} configured` : "unknown"}
              />
            </ul>
            <div className="vx-rise mt-7 flex flex-wrap gap-3" style={rise(320)}>
              {writesEnabled() && (
                <Link href="/new" className="vx-btn-primary">
                  New assessment <span aria-hidden="true">→</span>
                </Link>
              )}
              {!backendDown && !noAssessments && page && (
                <a href="#assessments" className="vx-btn-ghost">
                  Browse assessments <span aria-hidden="true">↓</span>
                </a>
              )}
            </div>
          </div>

          <div className="relative min-w-0 lg:col-span-5">
            {/* The WebGL brain is drawn into this box; it mirrors the backend state in the chips. */}
            <div id={CORE_ID} className="h-60 sm:h-72 lg:h-[22rem]" aria-hidden="true" />
            <p className="vx-rise mt-1 flex items-center justify-center gap-2 text-[11px] text-mist-500" style={rise(400)}>
              <StatusIcon tone={core.tone} />
              Neural core · {core.text}
            </p>
          </div>
        </section>

        {/* ------------------------------------------------------------ key figures */}
        {backendDown && !health.ok ? (
          <ApiError result={health} what="the dashboard" />
        ) : !recent.ok ? (
          <ApiError result={recent} what="assessment figures" />
        ) : (
          stats && <KeyFigures stats={stats} now={now} />
        )}

        {/* ------------------------------------------------------------------ charts */}
        {stats && stats.sample > 0 && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="vx-rise min-w-0" style={rise(520)}>
              <Card title="Scan outcomes" subtitle={windowLabel(stats)} className="h-full">
                <OutcomeBar parts={stats.outcomes} />
                <AttentionList items={stats.attention} now={now} />
              </Card>
            </div>
            <div className="vx-rise min-w-0" style={rise(600)}>
              <Card title="Pipeline coverage" subtitle={`Assessments that reached each stage · ${windowLabel(stats)}`} className="h-full">
                <CoverageList rows={stats.coverage} sample={stats.sample} />
              </Card>
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------------ system */}
        {!backendDown && (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="vx-rise min-w-0" style={rise(660)}>
              <Card title="Backend" subtitle="Liveness and readiness" className="h-full">
                {health.ok ? (
                  <dl className="space-y-2.5 text-sm">
                    <Row label="Status">
                      <Pill value="ok" />
                    </Row>
                    <Row label="Version">
                      <span className="font-mono text-xs text-mist-300">{health.data.version}</span>
                    </Row>
                    <Row label="API">
                      <span className="font-mono text-xs text-mist-300">{health.data.api_version}</span>
                    </Row>
                  </dl>
                ) : (
                  <ApiError result={health} what="backend health" />
                )}
                <h3 className="mb-3 mt-5 border-t border-white/[0.06] pt-4 text-xs font-medium text-mist-400">Readiness</h3>
                {readiness ? (
                  <dl className="space-y-2.5 text-sm">
                    <Row label="Overall">
                      <Pill value={readiness.status} />
                    </Row>
                    {Object.entries(readiness.checks).map(([k, v]) => (
                      <Row key={k} label={checkLabel(k)}>
                        <Pill value={v ? "ok" : "failed"} />
                      </Row>
                    ))}
                  </dl>
                ) : !ready.ok ? (
                  <ApiError result={ready} what="readiness" />
                ) : (
                  <Empty>The backend sent a readiness response the console does not understand.</Empty>
                )}
              </Card>
            </div>
            <div className="vx-rise min-w-0" style={rise(720)}>
              <Card
                title="Integrations"
                subtitle={integrations.ok ? `${configured.length} of ${enabled.length} enabled are configured` : undefined}
                className="h-full"
              >
                {integrations.ok ? (
                  integrations.data.length ? (
                    <ul className="space-y-2.5 text-sm">
                      {integrations.data.map((i) => (
                        <li key={i.integration_id} title={i.permission_boundary}>
                          {/* Names wrap rather than truncate: the full name is shown nowhere else. */}
                          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
                            <span className="min-w-0 break-words text-mist-300">{i.name}</span>
                            <Pill
                              value={!i.enabled ? "disabled" : i.configured ? "configured" : "not configured"}
                              tone={!i.enabled ? "muted" : i.configured ? "good" : "warn"}
                            />
                          </div>
                          {i.enabled && !i.configured && i.missing_requirements?.length ? (
                            // These name configured executables, which can be absolute paths: mask them.
                            <p className="mt-1 break-words text-[11px] text-mist-500">{i.missing_requirements.map(redactPaths).join("; ")}</p>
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
          </div>
        )}

        {/* ----------------------------------------------------------- assessments */}
        {!backendDown && !noAssessments && page && (
          <div className="vx-rise" style={rise(780)}>
            <Card
              id="assessments"
              title="Assessments"
              subtitle={scanStatus ? `Newest first · ${scanStatus} scans only` : "Newest first"}
              actions={
                <FilterChips
                  current={scanStatus}
                  href={(status) => dashboardHref(0, status)}
                  options={[
                    { value: undefined, label: "All" },
                    { value: "completed", label: "Completed" },
                    { value: "partial", label: "Partial" },
                    { value: "failed", label: "Failed" },
                  ]}
                />
              }
            >
              {page.ok ? (
                page.data.items.length ? (
                  <>
                    {/* relative: the sr-only text in Matches cells is absolutely positioned; without a
                        positioned scroller it escapes the scroll box and widens the page on phones. */}
                    <div className="relative -mx-5 overflow-x-auto px-5">
                      <table className="w-full min-w-[52rem] text-sm">
                        <thead className="border-b border-white/[0.06]">
                          <tr>
                            <th className={th}>Assessment</th>
                            <th className={th}>Target</th>
                            <th className={th}>Scan</th>
                            <th className={th}>SBOM</th>
                            <th className={`${th} text-right`}>Packages</th>
                            <th className={`${th} text-right`} title="Vulnerability matches by dependency">
                              Matches
                            </th>
                            <th className={th}>Stages</th>
                            <th className={th}>Started</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.05]">
                          {page.data.items.map((a) => (
                            <tr key={a.assessment_id} className="vx-row">
                              <td className={td}>
                                <Link
                                  href={`/assessments/${encodeURIComponent(a.assessment_id)}`}
                                  className="font-mono text-xs text-accent hover:text-ink hover:underline"
                                  title={a.assessment_id}
                                >
                                  {shortId(a.assessment_id)}
                                </Link>
                              </td>
                              <td className={`${td} max-w-[16rem]`} title={a.target_path}>
                                <span className="block truncate text-mist-200">{basename(a.target_path) || a.target_path}</span>
                                <span className="block truncate font-mono text-[11px] text-mist-400">{a.target_path}</span>
                              </td>
                              <td className={td}>
                                <Pill value={a.scan_status} />
                              </td>
                              <td className={td}>
                                <Pill value={a.sbom_completeness} />
                              </td>
                              <td className={`${td} text-right tabular-nums text-mist-300`}>{a.packages_count}</td>
                              <MatchCell status={a.scan_status} count={a.vulnerabilities_count} />
                              <td className={`${td} align-middle`}>
                                <StagePipeline item={a} />
                              </td>
                              <td className={`${td} whitespace-nowrap`}>
                                <span className="block text-xs text-mist-300">{relativeTime(a.scan_started_at, now)}</span>
                                <span className="block font-mono text-[11px] text-mist-400">{formatDate(a.scan_started_at)}</span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <StageLegend />
                    <MatchNotes items={page.data.items} />
                    <Pager total={page.data.total} limit={PAGE} offset={offset} href={(o) => dashboardHref(o, scanStatus)} />
                  </>
                ) : page.data.total > 0 ? (
                  <Empty>
                    No assessments on this page.{" "}
                    <Link href={dashboardHref(0, scanStatus)} className="text-accent underline underline-offset-2 hover:text-ink">
                      Back to the first page
                    </Link>
                  </Empty>
                ) : (
                  <Empty>
                    No assessments{scanStatus ? " match this filter" : " yet"}.{" "}
                    {writesEnabled() ? (
                      <>
                        <Link href="/new" className="text-accent underline underline-offset-2 hover:text-ink">
                          Start one
                        </Link>{" "}
                        or run
                      </>
                    ) : (
                      "Run"
                    )}{" "}
                    <code className="font-mono text-xs">vexreach</code> from the CLI.
                  </Empty>
                )
              ) : (
                <ApiError result={page} what="assessments" />
              )}
            </Card>
          </div>
        )}
      </div>
    </>
  );
}

function windowLabel(stats: DashboardStats): string {
  return stats.windowed
    ? `newest ${stats.sample} of ${formatCount(stats.total)}`
    : `all ${stats.sample} assessment${stats.sample === 1 ? "" : "s"}`;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <dt className="text-mist-500">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/** Matches column: a failed scan has no match data, and an unfinished one may be incomplete (see matchDisplay). */
function MatchCell({ status, count }: { status: string; count: number }) {
  const m = matchDisplay(status, count);
  if (m.note === "failed")
    return (
      <td className={`${td} text-right text-mist-500`} title="The scan failed, so there is no match data">
        <span aria-hidden="true">—</span>
        <span className="sr-only">No data: the scan failed</span>
      </td>
    );
  return (
    <td
      className={`${td} text-right tabular-nums text-mist-300`}
      title={m.note === "partial" ? "The scan did not complete, so this count may be incomplete" : undefined}
    >
      {m.text}
      {m.note === "partial" && <span className="sr-only"> (at least; the scan did not complete)</span>}
    </td>
  );
}

/** Explains the dash and the ≥ in the Matches column, when the page shows either. */
function MatchNotes({ items }: { items: AssessmentSummaryItem[] }) {
  const notes = new Set(items.map((a) => matchDisplay(a.scan_status, a.vulnerabilities_count).note));
  if (!notes.has("failed") && !notes.has("partial")) return null;
  return (
    <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-mist-500">
      <span className="text-mist-400">Matches:</span>
      {notes.has("failed") && <span>— the scan failed, so there is no match data</span>}
      {notes.has("partial") && <span>≥ the scan did not complete, so the count may be incomplete</span>}
    </p>
  );
}

function KeyFigures({ stats, now }: { stats: DashboardStats; now: number }) {
  const { latest, latestCompleted, trend } = stats;
  const week = stats.lastWeek;
  const weekText =
    week.count === 0 ? "None started in the last 7 days" : `${week.count}${week.atLeast ? "+" : ""} started in the last 7 days`;

  return (
    <section aria-label="Key figures">
      <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile hero label="Assessments" value={formatCount(stats.total)} detail={weekText} delay={420} />

        {latest ? (
          <>
            <StatTile
              label="Latest assessment"
              value={relativeTime(latest.scan_started_at, now)}
              detail={
                <>
                  <Pill value={latest.scan_status} />
                  <span className="truncate" title={latest.target_path}>
                    {basename(latest.target_path) || latest.target_path}
                  </span>
                </>
              }
              href={`/assessments/${encodeURIComponent(latest.assessment_id)}`}
              linkLabel="Open assessment"
              delay={480}
            />
            {/* A failed scan stores no vulnerabilities, so only completed scans give a real count. */}
            <StatTile
              label="Vulnerability matches"
              hint="latest completed scan"
              value={latestCompleted ? formatCount(latestCompleted.vulnerabilities_count) : "—"}
              plot={
                trend.length > 1 ? (
                  // Keyed by its scans, so new data starts with nothing selected.
                  <Sparkline key={trend.map((p) => p.id).join()} points={trend} unit="matches" label="Vulnerability matches" />
                ) : undefined
              }
              detail={
                !latestCompleted
                  ? stats.windowed
                    ? `No completed scan among the newest ${stats.sample}`
                    : "No completed scan yet"
                  : trend.length > 1
                    ? `Last ${trend.length} completed scans · matched by dependency, before reachability`
                    : "Matched by dependency, before reachability"
              }
              delay={540}
            />
            <StatTile
              label="Complete SBOMs"
              hint={stats.windowed ? `newest ${stats.sample}` : undefined}
              value={`${stats.sbomPercent}%`}
              plot={<Meter value={stats.sbomComplete} max={stats.sample} label="Assessments with a complete SBOM" delay={700} />}
              detail={`${stats.sbomComplete} of ${stats.sample} assessments`}
              delay={600}
            />
          </>
        ) : (
          <div className="vx-tile vx-rise flex min-w-0 flex-col justify-center sm:col-span-1 xl:col-span-3" style={rise(480)}>
            <dt className="text-sm font-medium text-ink">No assessments yet</dt>
            <dd className="mt-1.5 text-sm text-mist-400">
              Scan outcomes, pipeline coverage and trends appear here after the first assessment. Start one from{" "}
              <span className="text-mist-200">New assessment</span> (when writes are enabled) or run{" "}
              <code className="font-mono text-xs text-mist-300">vexreach</code> from the CLI.
            </dd>
          </div>
        )}
      </dl>
    </section>
  );
}
