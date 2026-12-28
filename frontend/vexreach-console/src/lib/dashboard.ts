/**
 * Dashboard figures, computed from the assessment summaries the backend returns
 * (GET /api/v1/assessments, newest first). Pure functions, no I/O, so they can be
 * unit-tested with node:test (src/lib/dashboard.test.mts).
 *
 * These are counts of what the backend already decided. Nothing here derives,
 * changes or summarises an OpenVEX verdict.
 */
import type { AssessmentSummaryItem, ReadinessResponse } from "./types";

/** The backend's page-size cap (limit <= 200): figures cover at most the newest 200. */
export const WINDOW = 200;
export const DAY_MS = 86_400_000;

export const SCAN_OUTCOMES = ["completed", "partial", "failed"] as const;
export type ScanOutcome = (typeof SCAN_OUTCOMES)[number] | "other";

export const STAGES = [
  { key: "has_intelligence", label: "Intelligence", short: "intel" },
  { key: "has_reachability", label: "Reachability", short: "reach" },
  { key: "has_attack_paths", label: "Attack paths", short: "paths" },
  { key: "has_risk", label: "Risk", short: "risk" },
  { key: "has_openvex", label: "OpenVEX", short: "vex" },
] as const;
export type StageKey = (typeof STAGES)[number]["key"];

export interface Part<K extends string> {
  key: K;
  count: number;
  /** Whole percent (see wholePercents): the parts of one whole add up to 100 (or all 0). */
  percent: number;
}

export interface DashboardStats {
  /** Every assessment the backend holds. */
  total: number;
  /** How many of the newest assessments the figures below are based on. */
  sample: number;
  /** True when sample < total (the backend holds more than one window). */
  windowed: boolean;
  outcomes: Part<ScanOutcome>[];
  sbomComplete: number;
  /** Share of the sample with a complete SBOM (see ratioPercent). */
  sbomPercent: number;
  coverage: (Part<StageKey> & { label: string; short: string })[];
  /** Assessments started in the last 7 days. `atLeast`: the true count may be higher. */
  lastWeek: { count: number; atLeast: boolean };
  latest: AssessmentSummaryItem | null;
  /**
   * The newest assessment whose scan completed. A failed scan stores no vulnerabilities, so
   * its count of 0 means "no data", not "no matches": match figures use completed scans only.
   */
  latestCompleted: AssessmentSummaryItem | null;
  /** Vulnerability matches of the newest completed scans (at most 12), oldest → newest. */
  trend: { id: string; startedAt: string; value: number }[];
  /** The newest assessments (at most 3) whose scan did not complete: partial, failed or unknown. */
  attention: AssessmentSummaryItem[];
}

/**
 * Whole percents of one whole that sum to exactly 100, rounded so they never overstate
 * completeness: 100 only when a part is the whole, 0 only when a part is empty. Each
 * non-empty part gets at least 1 (taken from the largest part), and largest-remainder
 * rounding hands out what is left, ties to the earlier part.
 */
export function wholePercents(counts: number[]): number[] {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total <= 0) return counts.map(() => 0);
  const raw = counts.map((c) => (c / total) * 100);
  const pct = raw.map((r, i) => (counts[i] > 0 ? Math.max(1, Math.floor(r)) : 0));
  let rest = 100 - pct.reduce((a, b) => a + b, 0);
  const order = raw
    .map((r, i) => ({ i, frac: r - Math.floor(r) }))
    .filter(({ i }) => counts[i] > 0 && pct[i] === Math.floor(raw[i]))
    .sort((a, b) => b.frac - a.frac || a.i - b.i);
  for (const { i } of order) {
    if (rest <= 0) break;
    if (pct[i] + 1 >= 100 && counts[i] < total) continue;
    pct[i] += 1;
    rest -= 1;
  }
  // The minimum of 1 per non-empty part can overshoot: take the excess from the largest parts
  // (of equal ones, the smaller count), so a larger count never shows a smaller percent.
  while (rest < 0) {
    let big = -1;
    for (let i = 0; i < pct.length; i++) {
      if (pct[i] <= 1) continue;
      if (big < 0 || pct[i] > pct[big] || (pct[i] === pct[big] && counts[i] < counts[big])) big = i;
    }
    if (big < 0) break;
    pct[big] -= 1;
    rest += 1;
  }
  return pct;
}

/** count / whole as a whole percent that never rounds to 100 before it is complete, or to 0 while it is not empty. */
export function ratioPercent(count: number, whole: number): number {
  if (!(whole > 0) || !(count > 0)) return 0;
  if (count >= whole) return 100;
  return Math.min(99, Math.max(1, Math.round((count / whole) * 100)));
}

function time(iso: string | null | undefined): number {
  if (!iso) return Number.NaN;
  return Date.parse(iso);
}

export function computeDashboard(items: AssessmentSummaryItem[], total: number, now: number): DashboardStats {
  const sample = items.length;
  const safeTotal = Math.max(total, sample);

  const outcomeCounts: Record<ScanOutcome, number> = { completed: 0, partial: 0, failed: 0, other: 0 };
  for (const a of items) {
    const s = (SCAN_OUTCOMES as readonly string[]).includes(a.scan_status) ? (a.scan_status as ScanOutcome) : "other";
    outcomeCounts[s] += 1;
  }
  const outcomeKeys: ScanOutcome[] = [...SCAN_OUTCOMES, "other"];
  const outcomePct = wholePercents(outcomeKeys.map((k) => outcomeCounts[k]));
  const outcomes = outcomeKeys.map((key, i) => ({ key, count: outcomeCounts[key], percent: outcomePct[i] }));

  const coverage = STAGES.map((stage) => {
    const count = items.filter((a) => a[stage.key] === true).length;
    return { key: stage.key, label: stage.label, short: stage.short, count, percent: ratioPercent(count, sample) };
  });

  const weekAgo = now - 7 * DAY_MS;
  const started = items.map((a) => time(a.scan_started_at));
  const lastWeekCount = started.filter((t) => Number.isFinite(t) && t >= weekAgo).length;
  // The window holds only the newest assessments. If every one of them is from the last
  // week and the backend holds more, older pages may hold more recent ones too.
  const windowed = safeTotal > sample;
  const allRecent = sample > 0 && started.every((t) => Number.isFinite(t) && t >= weekAgo);
  const completed = items.filter((a) => a.scan_status === "completed");
  const sbomComplete = items.filter((a) => a.sbom_completeness === "complete").length;

  return {
    total: safeTotal,
    sample,
    windowed,
    outcomes,
    sbomComplete,
    sbomPercent: ratioPercent(sbomComplete, sample),
    coverage,
    lastWeek: { count: lastWeekCount, atLeast: windowed && allRecent },
    latest: items[0] ?? null,
    latestCompleted: completed[0] ?? null,
    trend: completed
      .slice(0, 12)
      .reverse()
      .map((a) => ({ id: a.assessment_id, startedAt: a.scan_started_at, value: a.vulnerabilities_count })),
    attention: items.filter((a) => a.scan_status !== "completed").slice(0, 3),
  };
}

/** 1,284 below ten thousand; compact (12.9K, 1.2M) above. */
export function formatCount(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (Math.abs(n) < 10_000) return Math.round(n).toLocaleString("en-US");
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

/** "just now", "5 min ago", "3 h ago", "2 days ago", then a date. Future times read "just now". */
export function relativeTime(iso: string | null | undefined, now: number): string {
  const t = time(iso);
  if (!Number.isFinite(t)) return "—";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d} ${d === 1 ? "day" : "days"} ago`;
  return new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The first 8 characters of a UUID (enough to tell a page of them apart); other ids unchanged. */
export function shortId(id: string): string {
  return UUID.test(id) ? id.slice(0, 8) : id;
}

const CHECK_LABELS: Record<string, string> = {
  sqlite_storage: "SQLite storage",
  evidence_dir: "Evidence directory",
  // True when API auth is off, or on with keys set: it says the settings are consistent,
  // not that API auth is enabled.
  auth_configured: "Auth settings valid",
};

/** Readiness check key → label: known keys get their name, others "some_check" → "Some check". */
export function checkLabel(key: string): string {
  if (Object.hasOwn(CHECK_LABELS, key)) return CHECK_LABELS[key];
  const words = key.replace(/[_-]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1) : key;
}

/** Last segment of a POSIX or Windows path: "/srv/app/" → "app", "C:\\x\\y" → "y". */
export function basename(path: string | null | undefined): string {
  if (!path) return "";
  const parts = path.split(/[\\/]+/).filter(Boolean);
  return parts.length ? parts[parts.length - 1] : path;
}

/** Link to the assessments table: page `offset`, optional scan-status filter (undefined = all). */
export function dashboardHref(offset: number, status: string | undefined): string {
  const q = new URLSearchParams();
  if (status) q.set("scan_status", status);
  if (offset > 0) q.set("offset", String(offset));
  const s = q.toString();
  return `${s ? `/?${s}` : "/"}#assessments`;
}

export type TableSource = "own" | "window" | "fetch" | "none";

/**
 * Where the assessments table gets its rows. A filtered view, or a page past the figure
 * window, has a request of its own ("own"). Otherwise the table reuses the window when the
 * window holds the page ("window"), or asks for the page when the window came back short
 * ("fetch"). When every list request failed, that one failure is already reported with the
 * figures, so the table is left out ("none") instead of repeating it.
 */
export function tableSource(o: {
  own: { ok: boolean } | null;
  window: { ok: true; items: number; total: number } | { ok: false };
  offset: number;
  pageSize: number;
}): TableSource {
  if (o.own) return o.own.ok || o.window.ok ? "own" : "none";
  if (!o.window.ok) return "none";
  return o.offset + o.pageSize <= o.window.items || o.window.items >= o.window.total ? "window" : "fetch";
}

/**
 * How the table shows a scan's vulnerability matches. A failed scan stores no
 * vulnerabilities, so its 0 is missing data ("failed": shown as a dash). Any other scan that
 * did not complete may be missing some ("partial": shown as a lower bound, ≥ n).
 */
export function matchDisplay(scanStatus: string, count: number): { text: string; note: "none" | "failed" | "partial" } {
  if (scanStatus === "completed") return { text: String(count), note: "none" };
  if (scanStatus === "failed") return { text: "—", note: "failed" };
  return { text: `≥${count}`, note: "partial" };
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * A /readyz body (200 or 503) if it has the backend's shape, else null. A gateway in front
 * of the backend can answer 503 with JSON of its own.
 */
export function asReadiness(body: unknown): ReadinessResponse | null {
  if (!isRecord(body) || (body.status !== "ready" && body.status !== "degraded") || !isRecord(body.checks)) return null;
  const entries = Object.entries(body.checks);
  if (!entries.every(([, v]) => typeof v === "boolean")) return null;
  return {
    status: body.status,
    storage_writable: body.storage_writable === true,
    output_dir_accessible: body.output_dir_accessible === true,
    // fromEntries defines own properties: a key such as "__proto__" stays an ordinary check.
    checks: Object.fromEntries(entries) as Record<string, boolean>,
  };
}

/** True for a paginated list response: numeric total and an items array. */
export function isPageShape(body: unknown): body is { total: number; items: unknown[] } {
  return isRecord(body) && typeof body.total === "number" && Number.isFinite(body.total) && Array.isArray(body.items);
}
