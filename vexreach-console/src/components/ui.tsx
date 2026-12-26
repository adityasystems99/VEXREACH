import Link from "next/link";
import type { ReactNode } from "react";
import type { ApiResult } from "@/lib/backend";

type Tone = "good" | "warn" | "bad" | "info" | "muted";

const TONE_CLASS: Record<Tone, string> = {
  good: "border-signal-emerald/40 bg-signal-emerald/10 text-signal-emerald",
  warn: "border-signal-amber/40 bg-signal-amber/10 text-signal-amber",
  bad: "border-signal-red/40 bg-signal-red/10 text-signal-red",
  info: "border-signal-blue/40 bg-signal-blue/10 text-signal-blue",
  muted: "border-navy-700 bg-navy-800/60 text-slate-400",
};

const VALUE_TONE: Record<string, Tone> = {
  // scan / job / readiness
  completed: "good",
  complete: "good",
  ready: "good",
  ok: "good",
  partial: "warn",
  incomplete: "warn",
  queued: "info",
  running: "info",
  degraded: "warn",
  failed: "bad",
  // severity
  CRITICAL: "bad",
  HIGH: "bad",
  MEDIUM: "warn",
  LOW: "info",
  NEGLIGIBLE: "muted",
  UNKNOWN: "muted",
  // reachability
  reachable: "bad",
  no_path_within_supported_subset: "good",
  unresolved: "warn",
  analysis_incomplete: "warn",
  missing_candidate_symbols: "muted",
  target_symbol_not_found: "muted",
  // OpenVEX
  affected: "bad",
  not_affected: "good",
  fixed: "good",
  under_investigation: "warn",
  // dependency scope
  direct: "info",
  transitive: "muted",
};

export function Pill({ value, tone }: { value: string | null | undefined; tone?: Tone }) {
  const t = tone ?? (value ? VALUE_TONE[value] : undefined) ?? "muted";
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 font-mono text-[11px] ${TONE_CLASS[t]}`}
    >
      {value ? value.replace(/_/g, " ") : "—"}
    </span>
  );
}

/** Tri-state flag: true / false / not evaluated (null). */
export function Flag({ value, label }: { value: boolean | null | undefined; label?: string }) {
  if (value === null || value === undefined) {
    return <Pill value={label ? `${label}: n/a` : "n/a"} tone="muted" />;
  }
  return <Pill value={label ? `${label}: ${value ? "yes" : "no"}` : value ? "yes" : "no"} tone={value ? "info" : "muted"} />;
}

export function Card({ title, children, actions }: { title?: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="rounded-lg border border-navy-800 bg-navy-950/80">
      {(title || actions) && (
        <header className="flex items-center justify-between gap-4 border-b border-navy-800 px-4 py-3">
          {title && <h2 className="text-sm font-semibold tracking-wide text-signal-ice">{title}</h2>}
          {actions}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function ApiError({ result, what }: { result: Extract<ApiResult<unknown>, { ok: false }>; what: string }) {
  const tone = result.reason === "http" && result.status === 404 ? "muted" : "bad";
  return (
    <div
      className={`rounded-md border px-4 py-3 text-sm ${
        tone === "bad"
          ? "border-signal-red/40 bg-signal-red/5 text-red-200"
          : "border-navy-700 bg-navy-900 text-slate-300"
      }`}
    >
      <p className="font-medium">
        Could not load {what}
        {result.status ? ` (HTTP ${result.status})` : ""}
      </p>
      <p className="mt-1 text-slate-400">{result.message}</p>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-slate-500">{children}</p>;
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <pre className="max-h-[70vh] overflow-auto rounded-md border border-navy-800 bg-graphite p-4 font-mono text-xs leading-relaxed text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function Pager({
  total,
  limit,
  offset,
  href,
}: {
  total: number;
  limit: number;
  offset: number;
  href: (offset: number) => string;
}) {
  if (total <= limit && offset === 0) return null;
  const prev = Math.max(0, offset - limit);
  const next = offset + limit;
  const linkCls = "rounded border border-navy-700 px-3 py-1 hover:border-signal-blue hover:text-signal-blue";
  const offCls = "rounded border border-navy-800 px-3 py-1 text-slate-600";
  return (
    <nav className="mt-4 flex items-center justify-between text-xs text-slate-400">
      <span>
        {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {total}
      </span>
      <span className="flex gap-2">
        {offset > 0 ? <Link className={linkCls} href={href(prev)}>Previous</Link> : <span className={offCls}>Previous</span>}
        {next < total ? <Link className={linkCls} href={href(next)}>Next</Link> : <span className={offCls}>Next</span>}
      </span>
    </nav>
  );
}

export const th = "px-3 py-2 text-left text-[11px] font-medium uppercase tracking-wider text-slate-500";
export const td = "px-3 py-2 align-top";
