/**
 * Assessment page figures, counted from the findings the backend returns
 * (GET /api/v1/assessments/{id}/vulnerabilities). Pure functions, no I/O, so they can be
 * unit-tested with node:test (src/lib/assessment.test.mts).
 *
 * These are counts of what the backend already decided. The OpenVEX status of a finding
 * comes from the backend's deterministic policy; nothing here derives or changes one.
 */
import { ratioPercent, wholePercents, type Part } from "./dashboard.ts";
import { OPENVEX_STATUSES, REACHABILITY_STATES, SEVERITIES, type VulnerabilityView } from "./types.ts";

/** The backend's page-size cap for findings (limit <= 500). */
export const FINDINGS_PAGE = 500;
/** The figures read at most this many findings (four pages); beyond it they are labelled as a sample. */
export const FINDINGS_CAP = 2000;

/** Values outside the known set are counted as "other", missing ones as "none": never folded into a known value. */
export type VexKey = (typeof OPENVEX_STATUSES)[number] | "none" | "other";
export type SeverityKey = (typeof SEVERITIES)[number] | "other";
export type ReachKey = (typeof REACHABILITY_STATES)[number] | "none" | "other";

export interface FindingSummary {
  /** Every finding the backend reports for the assessment. */
  total: number;
  /** How many of them the counts below are based on. */
  sample: number;
  /** True when sample < total. */
  windowed: boolean;
  /** OpenVEX status per finding, in a fixed order. Parts of one whole: percents add up to 100. */
  openvex: Part<VexKey>[];
  /** Severity per finding. Each percent is a share of the sample (see ratioPercent). */
  severity: Part<SeverityKey>[];
  /** Reachability state per finding. Each percent is a share of the sample. */
  reachability: Part<ReachKey>[];
}

type Finding = Pick<VulnerabilityView, "severity" | "reachability_state" | "openvex_status">;

function tally<K extends string>(keys: readonly K[], values: K[]): Map<K, number> {
  const counts = new Map<K, number>(keys.map((k) => [k, 0]));
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  return counts;
}

/** Keys always listed, then the extra keys ("none", "other") only when something was counted under them. */
function listed<K extends string>(always: readonly K[], extra: readonly K[], counts: Map<K, number>): K[] {
  return [...always, ...extra.filter((k) => (counts.get(k) ?? 0) > 0)];
}

function classify<K extends string>(value: string | null | undefined, known: readonly string[], none: K | null): K | "other" {
  if (value === null || value === undefined || value === "") return none ?? ("other" as const);
  return known.includes(value) ? (value as K) : "other";
}

export function summarizeFindings(items: Finding[], total: number): FindingSummary {
  const sample = items.length;

  const vexValues = items.map((v) => classify<VexKey>(v.openvex_status, OPENVEX_STATUSES, "none"));
  const vexCounts = tally<VexKey>([...OPENVEX_STATUSES, "none", "other"], vexValues);
  const vexKeys = listed<VexKey>(OPENVEX_STATUSES, ["none", "other"], vexCounts);
  const vexPct = wholePercents(vexKeys.map((k) => vexCounts.get(k) ?? 0));

  // The backend filters severity case-insensitively, so "high" counts as HIGH here too.
  const sevValues = items.map((v) =>
    classify<SeverityKey>(typeof v.severity === "string" ? v.severity.toUpperCase() : v.severity, SEVERITIES, null),
  );
  const sevCounts = tally<SeverityKey>([...SEVERITIES, "other"], sevValues);
  const sevKeys = listed<SeverityKey>(SEVERITIES, ["other"], sevCounts);

  const reachValues = items.map((v) => classify<ReachKey>(v.reachability_state, REACHABILITY_STATES, "none"));
  const reachCounts = tally<ReachKey>([...REACHABILITY_STATES, "none", "other"], reachValues);
  const reachKeys = listed<ReachKey>(REACHABILITY_STATES, ["none", "other"], reachCounts);

  const share = <K extends string>(keys: K[], counts: Map<K, number>): Part<K>[] =>
    keys.map((key) => {
      const count = counts.get(key) ?? 0;
      return { key, count, percent: ratioPercent(count, sample) };
    });

  return {
    total: Math.max(total, sample),
    sample,
    windowed: sample < total,
    openvex: vexKeys.map((key, i) => ({ key, count: vexCounts.get(key) ?? 0, percent: vexPct[i] })),
    severity: share(sevKeys, sevCounts),
    reachability: share(reachKeys, reachCounts),
  };
}

/** Offsets of the pages after the first that the figures read: up to FINDINGS_CAP findings in all. */
export function laterPageOffsets(total: number): number[] {
  const offsets: number[] = [];
  for (let o = FINDINGS_PAGE; o < Math.min(total, FINDINGS_CAP); o += FINDINGS_PAGE) offsets.push(o);
  return offsets;
}

/** Elapsed time between two ISO timestamps: "850 ms", "4.2 s", "3 min 5 s", "2 h 4 min". Null when either is missing or invalid, or end < start. */
export function formatDuration(startIso: string | null | undefined, endIso: string | null | undefined): string | null {
  if (!startIso || !endIso) return null;
  const ms = Date.parse(endIso) - Date.parse(startIso);
  if (!Number.isFinite(ms) || ms < 0) return null;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s < 10 ? s.toFixed(1).replace(/\.0$/, "") : Math.floor(s)} s`;
  const totalS = Math.floor(s);
  const m = Math.floor(totalS / 60);
  if (m < 60) return totalS % 60 ? `${m} min ${totalS % 60} s` : `${m} min`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
}

/**
 * Error and warning notes of an assessment: the top-level list and the scan metadata's,
 * without duplicates, in first-seen order. Non-string entries are left out.
 */
export function mergeNotes(...lists: (unknown[] | null | undefined)[]): string[] {
  const out = new Set<string>();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const n of list) if (typeof n === "string" && n.trim()) out.add(n);
  }
  return [...out];
}
