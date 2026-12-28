import Link from "next/link";
import { notFound } from "next/navigation";
import type { CSSProperties, ReactNode } from "react";
import NeuralScene from "@/components/neural/NeuralScene";
import type { NeuralMood } from "@/components/neural/scene";
import { ApiError, Card, Empty, Flag, JsonView, Pager, Pill, StatusIcon, td, th, toneOf, type Tone } from "@/components/ui";
import {
  FINDINGS_PAGE,
  formatDuration,
  laterPageOffsets,
  mergeNotes,
  summarizeFindings,
  type FindingSummary,
  type ReachKey,
  type SeverityKey,
  type VexKey,
} from "@/lib/assessment";
import { apiGet, assessmentPath, redactPaths, routeId, type ApiResult } from "@/lib/backend";
import { basename, formatCount, isPageShape, relativeTime, STAGES } from "@/lib/dashboard";
import { first, formatDate, pick, toOffset } from "@/lib/format";
import {
  OPENVEX_STATUSES,
  REACHABILITY_STATES,
  SEVERITIES,
  type AssessmentDetail,
  type EvidenceArtifactsResponse,
  type PackageRecord,
  type Paginated,
  type VulnerabilityView,
} from "@/lib/types";
import { CountList, SegmentBar, type Segment } from "../../_dashboard/charts";
import { StatusChip } from "../../_dashboard/bits";
import { StatTile } from "../../_dashboard/figures";

export const dynamic = "force-dynamic";

const PAGE = 50;
const SCOPES = ["direct", "transitive", "unknown"] as const;
const CORE_ID = "vx-core";

/** Tabs backed by a dedicated endpoint whose JSON is shown as-is. */
const JSON_TABS = {
  reachability: {
    label: "Reachability",
    path: "/reachability",
    about: "Static reachability report, as the backend returned it.",
  },
  "attack-paths": {
    label: "Attack paths",
    path: "/attack-paths",
    about: "Attack-path analysis, as the backend returned it. It never sets a verdict.",
  },
  risk: {
    label: "Risk",
    path: "/risk",
    about: "Contextual risk scores, as the backend returned them. Risk never changes a verdict.",
  },
  policy: {
    label: "Policy evaluation",
    path: "/policy-evaluation",
    about: "How the backend's deterministic OpenVEX policy evaluated each finding.",
  },
  history: {
    label: "OpenVEX history",
    path: "/history",
    about: "OpenVEX revisions the backend recorded for this target path.",
  },
} as const;

const TABS = [
  ["findings", "Findings"],
  ["dependencies", "Dependencies"],
  ["openvex", "OpenVEX"],
  ...Object.entries(JSON_TABS).map(([k, v]) => [k, v.label] as const),
  ["evidence", "Evidence"],
] as const;

type TabKey = (typeof TABS)[number][0];
type SP = Record<string, string | string[] | undefined>;

/** Detail fields whose presence means a pipeline stage ran (the backend's has_* flags use the same fields). */
const STAGE_FIELDS: Record<(typeof STAGES)[number]["key"], keyof AssessmentDetail> = {
  has_intelligence: "intelligence",
  has_reachability: "reachability",
  has_attack_paths: "attack_paths",
  has_risk: "risk_assessment",
  has_openvex: "policy_evaluation",
};

const VEX_META: Record<VexKey, { label: string; tone: Tone; texture?: boolean }> = {
  affected: { label: "Affected", tone: "bad" },
  not_affected: { label: "Not affected", tone: "good" },
  // Shares green with its neighbour "not affected": hatched, so the two blocks stay apart.
  fixed: { label: "Fixed", tone: "good", texture: true },
  under_investigation: { label: "Under investigation", tone: "warn" },
  none: { label: "No statement", tone: "muted" },
  other: { label: "Other", tone: "muted", texture: true },
};

const rise = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;

export default async function AssessmentPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<SP>;
}) {
  const { id: rawId } = await params;
  const id = routeId(rawId);
  if (!id) notFound();
  const sp = await searchParams;
  const tab: TabKey = pick(sp.tab, TABS.map(([k]) => k)) ?? "findings";

  const [detail, findings] = await Promise.all([apiGet<AssessmentDetail>(assessmentPath(id)), loadFindingSummary(id)]);
  // Only a missing assessment stops the page. If the summary fails for another reason
  // (too large, transient error), the tabs still work: each has its own endpoint.
  if (!detail.ok && detail.reason === "http" && detail.status === 404) {
    return (
      <div className="space-y-5">
        <BackLink />
        <ApiError result={detail} what={`assessment ${id}`} />
      </div>
    );
  }
  const a = detail.ok && detail.data && typeof detail.data === "object" ? detail.data : null;
  const base = `/assessments/${encodeURIComponent(id)}`;
  const errors = a ? mergeNotes(a.errors, a.scan_metadata?.errors) : [];
  const warnings = a ? mergeNotes(a.warnings, a.scan_metadata?.warnings) : [];
  const now = Date.now();

  const scan = a?.scan_metadata?.scan_status;
  const target = a?.target?.target_path;
  const name = basename(target) || target || "Assessment";
  const started = a?.scan_metadata?.scan_started_at;
  const completed = a?.scan_metadata?.scan_completed_at;
  const took = formatDuration(started, completed);
  const stages = STAGES.map((s) => ({ ...s, on: a ? a[STAGE_FIELDS[s.key]] != null : false }));
  const stagesRun = stages.filter((s) => s.on).length;
  const sbom = a?.sbom?.completeness_status;
  const packages = a && Array.isArray(a.packages) ? a.packages.length : null;

  const mood: NeuralMood = !a ? "warn" : scan === "failed" ? "offline" : scan === "completed" && !errors.length ? "calm" : "warn";
  const coreText = !a ? "summary unavailable" : scan ? `scan ${scan.replace(/_/g, " ")}` : "scan status unknown";

  return (
    <>
      <NeuralScene variant="dashboard" anchorId={CORE_ID} mood={mood} />

      <div className="space-y-6">
        {/* ------------------------------------------------------------------ hero */}
        {/* Grid items get min-w-0: a grid column cannot otherwise shrink below its content. */}
        <section aria-labelledby="asm-title" className="grid items-center gap-6 lg:grid-cols-12 lg:gap-8">
          <div className="min-w-0 lg:col-span-8">
            <div className="vx-rise" style={rise(0)}>
              <BackLink />
            </div>
            <p className="vx-rise mt-5 flex items-center gap-2.5 text-[11px] uppercase tracking-[0.28em] text-accent/80" style={rise(60)}>
              <span className="vx-dot" aria-hidden="true" />
              Assessment
            </p>
            <h1
              id="asm-title"
              className="vx-rise mt-4 break-words font-display text-[2.1rem] leading-[1.06] tracking-[-0.02em] text-ink sm:text-[2.9rem]"
              style={rise(120)}
            >
              <span className="vx-gradient-text">{name}</span>
            </h1>
            <dl className="vx-rise mt-4 space-y-1.5 text-xs" style={rise(180)}>
              {target && (
                <div className="flex min-w-0 flex-wrap gap-x-2">
                  <dt className="text-mist-500">Target</dt>
                  <dd className="min-w-0 break-all font-mono text-mist-300">{target}</dd>
                </div>
              )}
              <div className="flex min-w-0 flex-wrap gap-x-2">
                <dt className="text-mist-500">ID</dt>
                <dd className="min-w-0 break-all font-mono text-mist-400">{id}</dd>
              </div>
            </dl>
            {a ? (
              <>
                <ul className="vx-rise mt-5 flex flex-wrap gap-2" aria-label="Assessment status" style={rise(240)}>
                  <StatusChip tone={toneOf(scan)} label="Scan" value={scan ? scan.replace(/_/g, " ") : "unknown"} />
                  <StatusChip tone={toneOf(sbom)} label="SBOM" value={sbom ? sbom.replace(/_/g, " ") : "unknown"} />
                  <StatusChip
                    tone={stagesRun === STAGES.length ? "good" : stagesRun === 0 ? "muted" : "info"}
                    label="Stages"
                    value={`${stagesRun} of ${STAGES.length} run`}
                  />
                </ul>
                <p className="vx-rise mt-4 text-xs text-mist-400" style={rise(300)}>
                  Started <span className="text-mist-200">{relativeTime(started, now)}</span>
                  <span className="font-mono text-mist-500"> · {formatDate(started)}</span>
                  {took && (
                    <>
                      {" "}
                      · took <span className="whitespace-nowrap text-mist-200">{took}</span>
                    </>
                  )}
                </p>
                <ol className="vx-rise mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-xs" aria-label="Pipeline stages, in order" style={rise(360)}>
                  {stages.map((s) => (
                    <li key={s.key} className="inline-flex items-center gap-1.5">
                      <StatusIcon tone={s.on ? "good" : "muted"} />
                      <span className={s.on ? "text-mist-200" : "text-mist-500"}>{s.label}</span>
                      <span className={s.on ? "sr-only" : "text-mist-500"}>{s.on ? "(done)" : "· not run"}</span>
                    </li>
                  ))}
                </ol>
              </>
            ) : (
              !detail.ok && (
                <div className="mt-5">
                  <ApiError result={detail} what="the assessment summary" />
                </div>
              )
            )}
          </div>

          <div className="relative min-w-0 lg:col-span-4">
            {/* The WebGL brain is drawn into this box; its mood follows the scan status. */}
            <div id={CORE_ID} className="h-60 sm:h-64 lg:h-[18rem]" aria-hidden="true" />
            <p className="vx-rise mt-1 flex items-center justify-center gap-2 text-[11px] text-mist-500" style={rise(420)}>
              <StatusIcon tone={!a ? "warn" : toneOf(scan)} />
              Neural core · {coreText}
            </p>
          </div>
        </section>

        {(errors.length > 0 || warnings.length > 0) && (
          <div className="vx-rise grid items-start gap-3 md:grid-cols-2" style={rise(440)}>
            <Notes items={errors} tone="bad" label="Errors" />
            <Notes items={warnings} tone="warn" label="Warnings" />
          </div>
        )}

        {/* ------------------------------------------------------------ key figures */}
        <KeyFigures
          findings={findings}
          scan={scan}
          packages={packages}
          sbom={sbom}
          vexRan={a ? stages.find((s) => s.key === "has_openvex")?.on : undefined}
          // The same failure as the summary's (backend down, say) is reported once, above.
          sameFailure={!detail.ok && !findings.ok && detail.reason === findings.reason && detail.status === findings.status}
        />

        {/* ------------------------------------------------------------------ charts */}
        {findings.ok && findings.data.sample > 0 && <FindingCharts s={findings.data} />}

        {/* ---------------------------------------------------------------- sections */}
        <div className="vx-rise space-y-4" style={rise(760)}>
          <nav id="sections" aria-label="Assessment sections" className="vx-tabs">
            {TABS.map(([key, label]) => (
              <Link
                key={key}
                href={key === "findings" ? base : `${base}?tab=${key}`}
                aria-current={tab === key ? "page" : undefined}
                scroll={false}
              >
                {label}
              </Link>
            ))}
          </nav>

          {tab === "findings" && <Findings id={id} base={base} sp={sp} />}
          {tab === "dependencies" && <Dependencies id={id} base={base} sp={sp} />}
          {tab === "openvex" && <OpenVex id={id} base={base} />}
          {tab === "evidence" && <Evidence id={id} />}
          {tab in JSON_TABS && <RawTab id={id} tab={tab as keyof typeof JSON_TABS} />}
        </div>
      </div>
    </>
  );
}

/**
 * Every finding (up to FINDINGS_CAP) for the figures: the first page, then the rest in
 * parallel. If a later page fails, the figures use the first page and say they are a sample.
 */
async function loadFindingSummary(id: string): Promise<ApiResult<FindingSummary>> {
  const path = assessmentPath(id, "/vulnerabilities");
  const head = await apiGet<unknown>(path, { limit: FINDINGS_PAGE, offset: 0 });
  if (!head.ok) return head;
  if (!isPageShape(head.data)) {
    return { ok: false, reason: "http", message: "The backend sent a response the console does not understand." };
  }
  const total = head.data.total;
  let items = head.data.items as VulnerabilityView[];
  const rest = await Promise.all(laterPageOffsets(total).map((offset) => apiGet<unknown>(path, { limit: FINDINGS_PAGE, offset })));
  if (rest.every((r) => r.ok && isPageShape(r.data))) {
    for (const r of rest) if (r.ok && isPageShape(r.data)) items = items.concat(r.data.items as VulnerabilityView[]);
  }
  const usable = items.filter((v): v is VulnerabilityView => typeof v === "object" && v !== null);
  return { ok: true, status: head.status, data: summarizeFindings(usable, total) };
}

const NOTES_SHOWN = 10;

function Notes({ items, tone, label }: { items: string[]; tone: "bad" | "warn"; label: string }) {
  if (!items.length) return null;
  const cls = tone === "bad" ? "border-signal-red/35 bg-signal-red/[0.06]" : "border-signal-amber/30 bg-signal-amber/[0.06]";
  return (
    <section aria-label={label} className={`min-w-0 rounded-2xl border px-4 py-3 text-sm ${cls}`}>
      <h2 className="flex items-center gap-2 font-medium text-mist-200">
        <StatusIcon tone={tone} />
        {label}
        <span className="text-xs font-normal tabular-nums text-mist-400">{items.length}</span>
      </h2>
      <ul className="mt-2 list-disc space-y-1 break-words pl-5 text-xs leading-relaxed text-mist-300 marker:text-mist-500">
        {items.slice(0, NOTES_SHOWN).map((n) => (
          <li key={n}>{redactPaths(n)}</li>
        ))}
      </ul>
      {items.length > NOTES_SHOWN && <p className="mt-1.5 text-xs text-mist-400">+{items.length - NOTES_SHOWN} more</p>}
    </section>
  );
}

function BackLink() {
  return (
    <Link href="/#assessments" className="inline-flex items-center gap-1.5 text-xs text-mist-400 hover:text-ink">
      <span aria-hidden="true">←</span> All assessments
    </Link>
  );
}

/**
 * A finding count as shown: a failed scan has no finding data (—); a scan that did not
 * complete, or figures read from a sample, give a lower bound (≥ n).
 */
function shown(count: number, scan: string | undefined, windowed: boolean): string {
  if (scan === "failed") return "—";
  return scan !== "completed" || windowed ? `≥${formatCount(count)}` : formatCount(count);
}

function KeyFigures({
  findings,
  scan,
  packages,
  sbom,
  vexRan,
  sameFailure,
}: {
  findings: ApiResult<FindingSummary>;
  scan: string | undefined;
  packages: number | null;
  sbom: string | undefined;
  /** Whether the OpenVEX stage ran; undefined when the summary is unavailable. */
  vexRan: boolean | undefined;
  sameFailure: boolean;
}) {
  const s = findings.ok ? findings.data : null;
  const vex = (k: VexKey) => s?.openvex.find((p) => p.key === k)?.count ?? 0;
  // No statement for any finding, or no findings and no OpenVEX stage: a 0 would mislead.
  const noVex = !s || (s.sample === 0 ? vexRan === false : vex("none") === s.sample);
  const sampleNote = s?.windowed ? `first ${formatCount(s.sample)} of ${formatCount(s.total)}` : undefined;
  const matchDetail =
    scan === "failed"
      ? "The scan failed, so there is no finding data"
      : scan === undefined
        ? "Scan status unknown, so the count may be incomplete"
        : scan !== "completed"
          ? "The scan did not complete, so the count may be incomplete"
          : "Matched by dependency, before reachability";
  const vexDetail = (text: string) =>
    scan === "failed" ? "The scan failed, so there is no finding data" : noVex ? "No OpenVEX statements yet" : text;

  return (
    <section aria-label="Key figures">
      <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          hero
          label="Vulnerability matches"
          value={s ? shown(s.total, scan, false) : "—"}
          detail={s ? matchDetail : "Findings could not be loaded"}
          delay={480}
        />
        <StatTile
          label="Packages"
          value={packages === null ? "—" : formatCount(packages)}
          detail={
            <>
              <span>SBOM</span>
              <Pill value={sbom} />
            </>
          }
          delay={540}
        />
        <StatTile
          label="Affected"
          hint={sampleNote}
          value={noVex || !s ? "—" : shown(vex("affected"), scan, s.windowed)}
          detail={vexDetail("Marked affected by the OpenVEX policy")}
          delay={600}
        />
        <StatTile
          label="Under investigation"
          hint={sampleNote}
          value={noVex || !s ? "—" : shown(vex("under_investigation"), scan, s.windowed)}
          detail={vexDetail("The evidence does not yet settle the status")}
          delay={660}
        />
      </dl>
      {!findings.ok && !sameFailure && (
        <div className="mt-4">
          <ApiError result={findings} what="the finding figures" />
        </div>
      )}
    </section>
  );
}

function FindingCharts({ s }: { s: FindingSummary }) {
  const scope = s.windowed ? `First ${formatCount(s.sample)} of ${formatCount(s.total)} findings` : `All ${formatCount(s.sample)} findings`;
  const vexParts: Segment[] = s.openvex.map((p) => ({ ...p, ...VEX_META[p.key] }));
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <div className="vx-rise min-w-0" style={rise(620)}>
        <Card title="OpenVEX status" subtitle={`${scope} · as the backend's policy decided`} className="h-full">
          <SegmentBar parts={vexParts} caption={`OpenVEX status of ${s.sample} findings`} column="Status" unit="Findings" />
          <p className="mt-4 border-t border-white/[0.06] pt-3 text-[11px] leading-relaxed text-mist-500">
            A finding is marked not affected only when every required check passes. Until then it stays under
            investigation.
          </p>
        </Card>
      </div>
      <div className="vx-rise min-w-0" style={rise(680)}>
        <Card title="Severity" subtitle={scope} className="h-full">
          <CountList
            label="Findings by severity"
            unit="findings"
            whole={s.sample}
            rows={s.severity.map((p) => ({
              ...p,
              name: `${severityLabel(p.key)} findings`,
              label: <Pill value={severityLabel(p.key)} tone={p.key === "other" ? "muted" : toneOf(p.key)} />,
            }))}
          />
        </Card>
      </div>
      <div className="vx-rise min-w-0" style={rise(740)}>
        <Card title="Reachability" subtitle={`${scope} · static analysis`} className="h-full">
          <CountList
            label="Findings by reachability state"
            unit="findings"
            whole={s.sample}
            rows={s.reachability.map((p) => ({
              ...p,
              name: `${reachLabel(p.key)} findings`,
              label: <Pill value={reachLabel(p.key)} tone={p.key === "none" || p.key === "other" ? "muted" : toneOf(p.key)} />,
            }))}
          />
          <p className="mt-4 border-t border-white/[0.06] pt-3 text-[11px] leading-relaxed text-mist-500">
            A reachable path does not establish exploitability.
          </p>
        </Card>
      </div>
    </div>
  );
}

function severityLabel(k: SeverityKey): string {
  return k === "other" ? "other" : k;
}

function reachLabel(k: ReachKey): string {
  return k === "none" ? "not analysed" : k.replace(/_/g, " ");
}

function hrefWith(base: string, params: Record<string, string | number | undefined>, hash: string) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "" && v !== 0) q.set(k, String(v));
  const s = q.toString();
  return `${s ? `${base}?${s}` : base}#${hash}`;
}

/** Wide tables scroll inside their panel. relative: keeps any absolutely positioned (sr-only) text inside the scroller. */
function TableScroll({ children }: { children: ReactNode }) {
  return <div className="relative -mx-5 overflow-x-auto px-5">{children}</div>;
}

async function Findings({ id, base, sp }: { id: string; base: string; sp: SP }) {
  const severity = pick(sp.severity, SEVERITIES);
  const reachability = pick(sp.reachability_state, REACHABILITY_STATES);
  const openvex = pick(sp.openvex_status, OPENVEX_STATUSES);
  const offset = toOffset(sp.offset);
  const filtered = Boolean(severity || reachability || openvex);

  const res = await apiGet<Paginated<VulnerabilityView> & { assessment_id: string }>(
    assessmentPath(id, "/vulnerabilities"),
    { severity, reachability_state: reachability, openvex_status: openvex, limit: PAGE, offset },
  );
  const filters = { severity, reachability_state: reachability, openvex_status: openvex };
  const ok = res.ok && isPageShape(res.data);

  return (
    <Card
      id="findings"
      title="Findings"
      subtitle={ok && res.ok ? `${formatCount(res.data.total)} ${filtered ? "matching" : "in all"}` : undefined}
      actions={
        <form action={`${base}#findings`} className="flex flex-wrap items-center gap-2 text-xs">
          <FilterSelect name="severity" value={severity} options={SEVERITIES} all="All severities" label="Severity" />
          <FilterSelect name="reachability_state" value={reachability} options={REACHABILITY_STATES} all="All reachability" label="Reachability" />
          <FilterSelect name="openvex_status" value={openvex} options={OPENVEX_STATUSES} all="All OpenVEX" label="OpenVEX status" />
          <button type="submit" className="vx-btn-ghost vx-btn-sm">
            Filter
          </button>
          {filtered && (
            <Link href={`${base}#findings`} className="vx-btn-sm inline-flex text-mist-400 hover:text-ink">
              Clear
            </Link>
          )}
        </form>
      }
    >
      <p className="mb-4 text-xs leading-relaxed text-mist-500">
        Each evidence flag is a separate assertion: a vulnerable dependency, a candidate symbol, a static path and a
        runtime observation are reported independently and never merged into one &quot;reachable&quot; flag.
      </p>
      {!res.ok ? (
        <ApiError result={res} what="findings" />
      ) : !ok ? (
        <Empty>The backend sent a findings response the console does not understand.</Empty>
      ) : res.data.items.length === 0 ? (
        <Empty>
          No findings{filtered ? " match these filters" : ""}.
          {res.data.total > 0 && (
            <>
              {" "}
              <Link href={hrefWith(base, filters, "findings")} className="text-accent underline underline-offset-2 hover:text-ink">
                Back to the first page
              </Link>
            </>
          )}
        </Empty>
      ) : (
        <>
          <TableScroll>
            <table className="w-full min-w-[62rem] text-sm">
              <thead className="border-b border-white/[0.06]">
                <tr>
                  <th className={th}>Vulnerability</th>
                  <th className={th}>Package</th>
                  <th className={th}>Severity</th>
                  <th className={th}>Evidence</th>
                  <th className={th}>Reachability</th>
                  <th className={`${th} text-right`}>Risk</th>
                  <th className={th}>OpenVEX</th>
                  <th className={th}>Fixed in</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {res.data.items.map((v) => (
                  <tr key={`${v.vulnerability_id}:${v.package_id}`} className="vx-row">
                    <td className={td}>
                      <div className="font-mono text-xs text-ink">{v.vulnerability_id}</div>
                      {v.aliases?.length > 0 && (
                        <div className="mt-0.5 max-w-[14rem] break-words font-mono text-[11px] text-mist-400">{v.aliases.join(", ")}</div>
                      )}
                    </td>
                    <td className={td}>
                      <div className="max-w-[14rem] break-words font-mono text-xs text-mist-200">
                        {v.package_name}
                        {v.package_version ? `@${v.package_version}` : ""}
                      </div>
                      <div className="text-[11px] text-mist-400">{v.ecosystem}</div>
                    </td>
                    <td className={td}>
                      <Pill value={v.severity} />
                    </td>
                    <td className={td}>
                      <div className="flex max-w-[16rem] flex-wrap gap-1">
                        <Flag label="dep" value={v.vulnerable_dependency_detected} />
                        <Flag label="symbol" value={v.candidate_symbol_identified} />
                        <Flag label="path" value={v.static_path_identified} />
                        <Flag label="runtime" value={v.runtime_execution_observed} />
                        {v.analysis_incomplete && <Pill value="analysis incomplete" tone="warn" />}
                        {v.evidence_insufficient && <Pill value="evidence insufficient" tone="warn" />}
                      </div>
                    </td>
                    <td className={td}>
                      <Pill value={v.reachability_state} />
                    </td>
                    <td className={`${td} text-right`}>
                      <div className="tabular-nums text-mist-200">{v.contextual_risk_score?.toFixed(1) ?? "—"}</div>
                      {v.risk_priority_tier && <div className="text-[11px] text-mist-400">{v.risk_priority_tier}</div>}
                    </td>
                    <td className={td}>
                      <Pill value={v.openvex_status} />
                      {v.openvex_justification && (
                        <div className="mt-1 max-w-[12rem] text-[11px] text-mist-400">{v.openvex_justification.replace(/_/g, " ")}</div>
                      )}
                    </td>
                    <td className={`${td} max-w-[10rem] break-words font-mono text-[11px] text-mist-400`}>
                      {v.fixed_versions?.join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <Pager
            total={res.data.total}
            limit={PAGE}
            offset={offset}
            href={(o) => hrefWith(base, { ...filters, offset: o }, "findings")}
          />
        </>
      )}
    </Card>
  );
}

async function Dependencies({ id, base, sp }: { id: string; base: string; sp: SP }) {
  const scope = pick(sp.scope, SCOPES);
  const ecosystemRaw = (first(sp.ecosystem) ?? "").trim();
  const ecosystem = /^[A-Za-z0-9._-]{1,40}$/.test(ecosystemRaw) ? ecosystemRaw : undefined;
  const offset = toOffset(sp.offset);
  const filtered = Boolean(scope || ecosystem);

  const res = await apiGet<Paginated<PackageRecord>>(assessmentPath(id, "/dependencies"), {
    ecosystem,
    scope,
    limit: PAGE,
    offset,
  });
  const ok = res.ok && isPageShape(res.data);

  return (
    <Card
      id="dependencies"
      title="Dependencies"
      subtitle={ok && res.ok ? `${formatCount(res.data.total)} ${filtered ? "matching" : "in the SBOM"}` : undefined}
      actions={
        <form action={`${base}#dependencies`} className="flex flex-wrap items-center gap-2 text-xs">
          <input type="hidden" name="tab" value="dependencies" />
          <input
            type="text"
            name="ecosystem"
            aria-label="Ecosystem"
            placeholder="ecosystem (pypi, golang…)"
            defaultValue={ecosystem ?? ""}
            className="w-48 max-w-full"
          />
          <FilterSelect name="scope" value={scope} options={SCOPES} all="All scopes" label="Dependency scope" />
          <button type="submit" className="vx-btn-ghost vx-btn-sm">
            Filter
          </button>
          {filtered && (
            <Link href={`${base}?tab=dependencies#dependencies`} className="vx-btn-sm inline-flex text-mist-400 hover:text-ink">
              Clear
            </Link>
          )}
        </form>
      }
    >
      {!res.ok ? (
        <ApiError result={res} what="dependencies" />
      ) : !ok ? (
        <Empty>The backend sent a dependencies response the console does not understand.</Empty>
      ) : res.data.items.length === 0 ? (
        <Empty>No dependencies{filtered ? " match these filters" : ""}.</Empty>
      ) : (
        <>
          <TableScroll>
            <table className="w-full min-w-[44rem] text-sm">
              <thead className="border-b border-white/[0.06]">
                <tr>
                  <th className={th}>Name</th>
                  <th className={th}>Version</th>
                  <th className={th}>Ecosystem</th>
                  <th className={th}>Scope</th>
                  <th className={th}>PURL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {res.data.items.map((p) => (
                  <tr key={p.package_id} className="vx-row">
                    <td className={`${td} max-w-[16rem] break-words font-mono text-xs text-mist-200`}>{p.name}</td>
                    <td className={`${td} font-mono text-xs text-mist-400`}>{p.version ?? "—"}</td>
                    <td className={`${td} text-xs text-mist-300`}>{p.ecosystem}</td>
                    <td className={td}>
                      <Pill value={p.dependency_scope} />
                    </td>
                    <td className={`${td} max-w-[22rem] break-all font-mono text-[11px] text-mist-400`}>{p.purl ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <Pager
            total={res.data.total}
            limit={PAGE}
            offset={offset}
            href={(o) => hrefWith(base, { tab: "dependencies", ecosystem, scope, offset: o }, "dependencies")}
          />
        </>
      )}
    </Card>
  );
}

async function OpenVex({ id, base }: { id: string; base: string }) {
  const res = await apiGet<unknown>(assessmentPath(id, "/openvex"));
  return (
    <Card
      title="OpenVEX document"
      subtitle="Generated by the backend's deterministic policy. Shown and downloaded unchanged."
      actions={
        res.ok ? (
          <a href={`${base}/openvex.json`} className="vx-btn-ghost vx-btn-sm">
            Download JSON <span aria-hidden="true">↓</span>
          </a>
        ) : undefined
      }
    >
      {res.ok ? <JsonView value={res.data} /> : <NotLoaded result={res} what="the OpenVEX document" stage="OpenVEX" />}
    </Card>
  );
}

async function Evidence({ id }: { id: string }) {
  const res = await apiGet<EvidenceArtifactsResponse>(assessmentPath(id, "/evidence"));
  if (!res.ok) return <ApiError result={res} what="evidence" />;
  const hashes = Object.entries(res.data?.evidence_hashes ?? {});
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Evidence artifacts" subtitle={`${hashes.length} recorded with a SHA-256 hash`} className="min-w-0">
        <dl className="mb-4 flex min-w-0 flex-wrap gap-x-2 text-xs">
          <dt className="text-mist-500">Directory</dt>
          <dd className="min-w-0 break-all font-mono text-mist-300">{res.data?.assessment_dir ?? "—"}</dd>
        </dl>
        {hashes.length ? (
          <TableScroll>
            <table className="w-full text-sm">
              <thead className="border-b border-white/[0.06]">
                <tr>
                  <th className={th}>Artifact</th>
                  <th className={th}>SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {hashes.map(([name, hash]) => (
                  <tr key={name} className="vx-row">
                    <td className={`${td} break-words font-mono text-xs text-mist-200`}>{name}</td>
                    <td className={`${td} break-all font-mono text-[11px] text-mist-400`}>{String(hash)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        ) : (
          <Empty>No evidence hashes recorded.</Empty>
        )}
      </Card>
      <Card title="Provenance" subtitle="As the backend recorded it" className="min-w-0">
        {res.data?.provenance ? <JsonView value={res.data.provenance} /> : <Empty>No provenance record.</Empty>}
      </Card>
    </div>
  );
}

async function RawTab({ id, tab }: { id: string; tab: keyof typeof JSON_TABS }) {
  const cfg = JSON_TABS[tab];
  const res = await apiGet<unknown>(assessmentPath(id, cfg.path));
  return (
    <Card title={cfg.label} subtitle={cfg.about}>
      {res.ok ? <JsonView value={res.data} /> : <NotLoaded result={res} what={cfg.label.toLowerCase()} stage={cfg.label} />}
    </Card>
  );
}

/**
 * A 404 from a stage endpoint means the stage has not run for this assessment (the backend
 * says so in its message): shown as a plain state, not an error. Anything else is an error.
 */
function NotLoaded({ result, what, stage }: { result: Extract<ApiResult<unknown>, { ok: false }>; what: string; stage: string }) {
  if (result.reason !== "http" || result.status !== 404) return <ApiError result={result} what={what} />;
  return (
    <div className="flex flex-col items-center gap-2 py-8 text-center">
      <span className="grid h-10 w-10 place-items-center rounded-full border border-white/10 bg-surface-900">
        <StatusIcon tone="muted" />
      </span>
      <p className="text-sm font-medium text-mist-200">No {stage.toLowerCase()} data</p>
      <p className="max-w-md text-xs text-mist-400">{result.message}</p>
    </div>
  );
}

function FilterSelect({
  name,
  value,
  options,
  all,
  label,
}: {
  name: string;
  value: string | undefined;
  options: readonly string[];
  all: string;
  label: string;
}) {
  return (
    <select name={name} defaultValue={value ?? ""} aria-label={label} className="max-w-full">
      <option value="">{all}</option>
      {options.map((o) => (
        <option key={o} value={o}>
          {o.replace(/_/g, " ")}
        </option>
      ))}
    </select>
  );
}
