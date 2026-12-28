import Link from "next/link";
import type { ReactNode } from "react";
import type { ApiResult } from "@/lib/backend";

export type Tone = "good" | "warn" | "bad" | "info" | "muted";

/** Status colour sits on the icon and the tint; the text stays in the ink colours. */
const TONE_BOX: Record<Tone, string> = {
  good: "border-signal-emerald/30 bg-signal-emerald/[0.08]",
  warn: "border-signal-amber/30 bg-signal-amber/[0.08]",
  bad: "border-signal-red/35 bg-signal-red/[0.09]",
  info: "border-accent/30 bg-accent/[0.08]",
  muted: "border-surface-700 bg-surface-800/60",
};

export const TONE_TEXT: Record<Tone, string> = {
  good: "text-signal-emerald",
  warn: "text-signal-amber",
  bad: "text-signal-red",
  info: "text-accent",
  muted: "text-mist-500",
};

const VALUE_TONE: Record<string, Tone> = {
  // scan / job / readiness
  completed: "good",
  complete: "good",
  ready: "good",
  ok: "good",
  configured: "good",
  partial: "warn",
  incomplete: "warn",
  queued: "info",
  running: "info",
  degraded: "warn",
  failed: "bad",
  unreachable: "bad",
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

export function toneOf(value: string | null | undefined): Tone {
  return (value ? VALUE_TONE[value] : undefined) ?? "muted";
}

/** A small glyph per tone, so state never rests on colour alone. Decorative: pair it with text. */
export function StatusIcon({ tone, className = "" }: { tone: Tone; className?: string }) {
  const common = {
    viewBox: "0 0 12 12",
    "aria-hidden": true,
    className: `h-3 w-3 shrink-0 ${TONE_TEXT[tone]} ${className}`,
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
  };
  switch (tone) {
    case "good":
      return (
        <svg {...common}>
          <path d="M2.5 6.4 5 8.8l4.6-5.3" />
        </svg>
      );
    case "warn":
      return (
        <svg {...common}>
          <path d="M6 2.6v4.2" />
          <circle cx="6" cy="9.3" r="0.55" fill="currentColor" stroke="none" />
        </svg>
      );
    case "bad":
      return (
        <svg {...common}>
          <path d="m3.2 3.2 5.6 5.6M8.8 3.2 3.2 8.8" />
        </svg>
      );
    case "info":
      return (
        <svg {...common}>
          <circle cx="6" cy="6" r="2.4" fill="currentColor" stroke="none" />
        </svg>
      );
    default:
      return (
        <svg {...common}>
          <path d="M3 6h6" />
        </svg>
      );
  }
}

export function Pill({ value, tone }: { value: string | null | undefined; tone?: Tone }) {
  const t = tone ?? toneOf(value);
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-4 text-mist-200 ${TONE_BOX[t]}`}
    >
      <StatusIcon tone={t} />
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

export function Card({
  title,
  subtitle,
  children,
  actions,
  id,
  className = "",
}: {
  title?: string;
  subtitle?: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
  id?: string;
  className?: string;
}) {
  const headingId = id && title ? `${id}-title` : undefined;
  return (
    <section id={id} aria-labelledby={headingId} className={`vx-panel vx-spot ${className}`}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-white/[0.06] px-5 py-3.5">
          {title && (
            <div className="min-w-0">
              <h2 id={headingId} className="text-sm font-semibold tracking-wide text-ink">
                {title}
              </h2>
              {subtitle && <p className="mt-0.5 text-xs text-mist-500">{subtitle}</p>}
            </div>
          )}
          {actions}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function ApiError({ result, what }: { result: Extract<ApiResult<unknown>, { ok: false }>; what: string }) {
  const tone: Tone = result.reason === "http" && result.status === 404 ? "muted" : "bad";
  return (
    <div
      role={tone === "bad" ? "alert" : undefined}
      className={`flex gap-3 rounded-xl border px-4 py-3 text-sm ${
        tone === "bad" ? "border-signal-red/35 bg-signal-red/[0.06] text-mist-200" : "border-surface-700 bg-surface-900 text-mist-300"
      }`}
    >
      <StatusIcon tone={tone} className="mt-1" />
      <div>
        <p className="font-medium">
          Could not load {what}
          {result.status ? ` (HTTP ${result.status})` : ""}
        </p>
        <p className="mt-1 text-mist-400">{result.message}</p>
      </div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-mist-500">{children}</p>;
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <pre className="max-h-[70vh] overflow-auto rounded-xl border border-surface-800 bg-void/80 p-4 font-mono text-xs leading-relaxed text-mist-300">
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
  const linkCls =
    "rounded-lg border border-surface-700 px-3 py-1.5 text-mist-300 transition-colors hover:border-accent/60 hover:text-ink";
  const offCls = "rounded-lg border border-surface-800 px-3 py-1.5 text-mist-600";
  return (
    <nav aria-label="Pagination" className="mt-4 flex items-center justify-between text-xs text-mist-400">
      <span className="tabular-nums">
        {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {total}
      </span>
      <span className="flex gap-2">
        {offset > 0 ? (
          <Link className={linkCls} href={href(prev)}>
            Previous
          </Link>
        ) : (
          <span className={offCls} aria-disabled="true">
            Previous
          </span>
        )}
        {next < total ? (
          <Link className={linkCls} href={href(next)}>
            Next
          </Link>
        ) : (
          <span className={offCls} aria-disabled="true">
            Next
          </span>
        )}
      </span>
    </nav>
  );
}

export const th = "px-3 py-2.5 text-left text-[11px] font-medium uppercase tracking-wider text-mist-500";
export const td = "px-3 py-2.5 align-top";
