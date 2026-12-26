import Link from "next/link";
import { notFound } from "next/navigation";
import { apiGet, assessmentPath, redactPaths, routeId } from "@/lib/backend";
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
import { ApiError, Card, Empty, Flag, JsonView, Pager, Pill, td, th } from "@/components/ui";

export const dynamic = "force-dynamic";

const PAGE = 50;
const SCOPES = ["direct", "transitive", "unknown"] as const;

/** Tabs backed by a dedicated endpoint whose JSON is shown as-is. */
const JSON_TABS = {
  reachability: { label: "Reachability", path: "/reachability" },
  "attack-paths": { label: "Attack paths", path: "/attack-paths" },
  risk: { label: "Risk", path: "/risk" },
  policy: { label: "Policy evaluation", path: "/policy-evaluation" },
  history: { label: "OpenVEX history", path: "/history" },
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

  const detail = await apiGet<AssessmentDetail>(assessmentPath(id));
  // Only a missing assessment stops the page. If the summary fails for another reason
  // (too large, transient error), the tabs still work: each has its own endpoint.
  if (!detail.ok && detail.reason === "http" && detail.status === 404) {
    return (
      <div className="space-y-4">
        <BackLink />
        <ApiError result={detail} what={`assessment ${id}`} />
      </div>
    );
  }
  const a = detail.ok ? detail.data : null;
  const base = `/assessments/${encodeURIComponent(id)}`;
  const notes = (list: (string[] | undefined)[]) => [...new Set(list.flatMap((l) => l ?? []))];
  const errors = a ? notes([a.errors, a.scan_metadata?.errors]) : [];
  const warnings = a ? notes([a.warnings, a.scan_metadata?.warnings]) : [];

  return (
    <div className="space-y-6">
      <BackLink />
      <header className="space-y-3">
        <h1 className="font-mono text-lg text-signal-ice">{id}</h1>
        {a ? (
          <>
            <p className="break-all font-mono text-xs text-slate-400">{a.target?.target_path ?? "—"}</p>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>scan</span> <Pill value={a.scan_metadata?.scan_status} />
              <span className="ml-2">SBOM</span> <Pill value={a.sbom?.completeness_status} />
              <span className="ml-2">{a.packages?.length ?? 0} packages</span>
              <span>· {a.vulnerabilities?.length ?? 0} vulnerability matches</span>
              <span>· started {formatDate(a.scan_metadata?.scan_started_at)}</span>
            </div>
          </>
        ) : (
          !detail.ok && <ApiError result={detail} what="the assessment summary" />
        )}
        <Notes items={errors} tone="bad" label="Errors" />
        <Notes items={warnings} tone="warn" label="Warnings" />
      </header>

      <nav className="flex flex-wrap gap-1 border-b border-navy-800">
        {TABS.map(([key, label]) => (
          <Link
            key={key}
            href={key === "findings" ? base : `${base}?tab=${key}`}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${
              tab === key
                ? "border-signal-blue text-signal-ice"
                : "border-transparent text-slate-500 hover:text-slate-300"
            }`}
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
  );
}

const NOTES_SHOWN = 10;

function Notes({ items, tone, label }: { items: string[]; tone: "bad" | "warn"; label: string }) {
  if (!items.length) return null;
  const cls =
    tone === "bad"
      ? "border-signal-red/40 bg-signal-red/5 text-red-200"
      : "border-signal-amber/40 bg-signal-amber/5 text-amber-100";
  return (
    <div className={`rounded-md border px-3 py-2 text-xs ${cls}`}>
      <p className="font-medium">{label}</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-4">
        {items.slice(0, NOTES_SHOWN).map((n) => (
          <li key={n}>{redactPaths(n)}</li>
        ))}
      </ul>
      {items.length > NOTES_SHOWN && <p className="mt-1 opacity-70">+{items.length - NOTES_SHOWN} more</p>}
    </div>
  );
}

function BackLink() {
  return (
    <Link href="/" className="text-xs text-slate-500 hover:text-signal-blue">
      ← All assessments
    </Link>
  );
}

function hrefWith(base: string, params: Record<string, string | number | undefined>) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "" && v !== 0) q.set(k, String(v));
  const s = q.toString();
  return s ? `${base}?${s}` : base;
}

async function Findings({ id, base, sp }: { id: string; base: string; sp: SP }) {
  const severity = pick(sp.severity, SEVERITIES);
  const reachability = pick(sp.reachability_state, REACHABILITY_STATES);
  const openvex = pick(sp.openvex_status, OPENVEX_STATUSES);
  const offset = toOffset(sp.offset);

  const res = await apiGet<Paginated<VulnerabilityView> & { assessment_id: string }>(
    assessmentPath(id, "/vulnerabilities"),
    { severity, reachability_state: reachability, openvex_status: openvex, limit: PAGE, offset },
  );
  const filters = { severity, reachability_state: reachability, openvex_status: openvex };

  return (
    <Card
      title="Findings"
      actions={
        <form action={base} className="flex flex-wrap items-center gap-2 text-xs">
          <FilterSelect name="severity" value={severity} options={SEVERITIES} all="All severities" />
          <FilterSelect name="reachability_state" value={reachability} options={REACHABILITY_STATES} all="All reachability" />
          <FilterSelect name="openvex_status" value={openvex} options={OPENVEX_STATUSES} all="All OpenVEX" />
          <button className="rounded-md border border-navy-700 px-3 py-1.5 hover:border-signal-blue hover:text-signal-blue">
            Filter
          </button>
        </form>
      }
    >
      <p className="mb-3 text-xs text-slate-500">
        Each column is a separate assertion: a vulnerable dependency, a candidate symbol, a static path and a runtime
        observation are reported independently and never merged into one &quot;reachable&quot; flag.
      </p>
      {!res.ok ? (
        <ApiError result={res} what="findings" />
      ) : res.data.items.length === 0 ? (
        <Empty>No findings{severity || reachability || openvex ? " match these filters" : ""}.</Empty>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-navy-800">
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
              <tbody className="divide-y divide-navy-800/70">
                {res.data.items.map((v) => (
                  <tr key={`${v.vulnerability_id}:${v.package_id}`} className="hover:bg-navy-900/60">
                    <td className={td}>
                      <div className="font-mono text-xs text-signal-ice">{v.vulnerability_id}</div>
                      {v.aliases.length > 0 && (
                        <div className="mt-0.5 max-w-[14rem] truncate font-mono text-[11px] text-slate-500" title={v.aliases.join(", ")}>
                          {v.aliases.join(", ")}
                        </div>
                      )}
                    </td>
                    <td className={td}>
                      <div className="font-mono text-xs">
                        {v.package_name}
                        {v.package_version ? `@${v.package_version}` : ""}
                      </div>
                      <div className="text-[11px] text-slate-500">{v.ecosystem}</div>
                    </td>
                    <td className={td}><Pill value={v.severity} /></td>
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
                    <td className={td}><Pill value={v.reachability_state} /></td>
                    <td className={`${td} text-right`}>
                      <div className="tabular-nums">{v.contextual_risk_score?.toFixed(1) ?? "—"}</div>
                      {v.risk_priority_tier && <div className="text-[11px] text-slate-500">{v.risk_priority_tier}</div>}
                    </td>
                    <td className={td}>
                      <Pill value={v.openvex_status} />
                      {v.openvex_justification && (
                        <div className="mt-1 text-[11px] text-slate-500">{v.openvex_justification.replace(/_/g, " ")}</div>
                      )}
                    </td>
                    <td className={`${td} font-mono text-[11px] text-slate-400`}>{v.fixed_versions.join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            total={res.data.total}
            limit={PAGE}
            offset={offset}
            href={(o) => hrefWith(base, { ...filters, offset: o })}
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

  const res = await apiGet<Paginated<PackageRecord>>(assessmentPath(id, "/dependencies"), {
    ecosystem,
    scope,
    limit: PAGE,
    offset,
  });

  return (
    <Card
      title="Dependencies"
      actions={
        <form action={base} className="flex flex-wrap items-center gap-2 text-xs">
          <input type="hidden" name="tab" value="dependencies" />
          <input type="text" name="ecosystem" placeholder="ecosystem (pypi, golang…)" defaultValue={ecosystem ?? ""} />
          <FilterSelect name="scope" value={scope} options={SCOPES} all="All scopes" />
          <button className="rounded-md border border-navy-700 px-3 py-1.5 hover:border-signal-blue hover:text-signal-blue">
            Filter
          </button>
        </form>
      }
    >
      {!res.ok ? (
        <ApiError result={res} what="dependencies" />
      ) : res.data.items.length === 0 ? (
        <Empty>No dependencies{scope || ecosystem ? " match these filters" : ""}.</Empty>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-navy-800">
                <tr>
                  <th className={th}>Name</th>
                  <th className={th}>Version</th>
                  <th className={th}>Ecosystem</th>
                  <th className={th}>Scope</th>
                  <th className={th}>PURL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800/70">
                {res.data.items.map((p) => (
                  <tr key={p.package_id} className="hover:bg-navy-900/60">
                    <td className={`${td} font-mono text-xs`}>{p.name}</td>
                    <td className={`${td} font-mono text-xs text-slate-400`}>{p.version ?? "—"}</td>
                    <td className={`${td} text-xs`}>{p.ecosystem}</td>
                    <td className={td}><Pill value={p.dependency_scope} /></td>
                    <td className={`${td} max-w-md truncate font-mono text-[11px] text-slate-500`} title={p.purl ?? ""}>
                      {p.purl ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            total={res.data.total}
            limit={PAGE}
            offset={offset}
            href={(o) => hrefWith(base, { tab: "dependencies", ecosystem, scope, offset: o })}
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
      actions={
        res.ok ? (
          <a
            href={`${base}/openvex.json`}
            className="rounded-md border border-navy-700 px-3 py-1.5 text-xs hover:border-signal-blue hover:text-signal-blue"
          >
            Download JSON
          </a>
        ) : undefined
      }
    >
      {res.ok ? <JsonView value={res.data} /> : <ApiError result={res} what="the OpenVEX document" />}
    </Card>
  );
}

async function Evidence({ id }: { id: string }) {
  const res = await apiGet<EvidenceArtifactsResponse>(assessmentPath(id, "/evidence"));
  if (!res.ok) return <ApiError result={res} what="evidence" />;
  const hashes = Object.entries(res.data.evidence_hashes);
  return (
    <div className="space-y-4">
      <Card title="Evidence artifacts">
        <p className="mb-3 break-all font-mono text-xs text-slate-400">{res.data.assessment_dir}</p>
        {hashes.length ? (
          <table className="w-full text-sm">
            <thead className="border-b border-navy-800">
              <tr>
                <th className={th}>Artifact</th>
                <th className={th}>SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800/70">
              {hashes.map(([name, hash]) => (
                <tr key={name}>
                  <td className={`${td} font-mono text-xs`}>{name}</td>
                  <td className={`${td} break-all font-mono text-[11px] text-slate-400`}>{hash}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No evidence hashes recorded.</Empty>
        )}
      </Card>
      <Card title="Provenance">
        {res.data.provenance ? <JsonView value={res.data.provenance} /> : <Empty>No provenance record.</Empty>}
      </Card>
    </div>
  );
}

async function RawTab({ id, tab }: { id: string; tab: keyof typeof JSON_TABS }) {
  const cfg = JSON_TABS[tab];
  const res = await apiGet<unknown>(assessmentPath(id, cfg.path));
  return (
    <Card title={cfg.label}>
      {res.ok ? <JsonView value={res.data} /> : <ApiError result={res} what={cfg.label.toLowerCase()} />}
    </Card>
  );
}

function FilterSelect({
  name,
  value,
  options,
  all,
}: {
  name: string;
  value: string | undefined;
  options: readonly string[];
  all: string;
}) {
  return (
    <select name={name} defaultValue={value ?? ""}>
      <option value="">{all}</option>
      {options.map((o) => (
        <option key={o} value={o}>
          {o.replace(/_/g, " ")}
        </option>
      ))}
    </select>
  );
}
