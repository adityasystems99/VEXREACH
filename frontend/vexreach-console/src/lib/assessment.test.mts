// Run with `npm test` (node --test; Node 24 runs TypeScript directly). No dependencies.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FINDINGS_CAP, FINDINGS_PAGE, formatDuration, laterPageOffsets, mergeNotes, summarizeFindings } from "./assessment.ts";

type F = { severity: string; reachability_state: string | null; openvex_status: string | null };
const f = (severity: string, reachability_state: string | null, openvex_status: string | null): F => ({
  severity,
  reachability_state,
  openvex_status,
});
const count = <K extends string>(parts: { key: K; count: number }[], key: K) => parts.find((p) => p.key === key)?.count;

describe("summarizeFindings", () => {
  it("counts each finding's backend status without changing it", () => {
    const s = summarizeFindings(
      [
        f("CRITICAL", "reachable", "affected"),
        f("HIGH", "unresolved", "under_investigation"),
        f("HIGH", "no_path_within_supported_subset", "not_affected"),
        f("LOW", null, "fixed"),
      ],
      4,
    );
    assert.equal(s.sample, 4);
    assert.equal(s.total, 4);
    assert.equal(s.windowed, false);
    assert.equal(count(s.openvex, "affected"), 1);
    assert.equal(count(s.openvex, "under_investigation"), 1);
    assert.equal(count(s.openvex, "not_affected"), 1);
    assert.equal(count(s.openvex, "fixed"), 1);
    assert.equal(count(s.severity, "HIGH"), 2);
    assert.equal(count(s.reachability, "none"), 1);
  });

  it("lists the known statuses in a fixed order, and none/other only when used", () => {
    const s = summarizeFindings([f("HIGH", "reachable", "affected")], 1);
    assert.deepEqual(
      s.openvex.map((p) => p.key),
      ["affected", "not_affected", "fixed", "under_investigation"],
    );
    assert.deepEqual(
      s.severity.map((p) => p.key),
      ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"],
    );
    assert.ok(!s.reachability.some((p) => p.key === "none" || p.key === "other"));
  });

  it("never folds a missing or unrecognised value into a known one", () => {
    const s = summarizeFindings([f("MODERATE", "something_new", "bogus"), f("", "", null)], 2);
    // An unknown severity is "other", not UNKNOWN (UNKNOWN is a value the backend sends).
    assert.equal(count(s.severity, "other"), 2);
    assert.equal(count(s.severity, "UNKNOWN"), 0);
    assert.equal(count(s.openvex, "other"), 1);
    assert.equal(count(s.openvex, "none"), 1);
    assert.equal(count(s.reachability, "other"), 1);
    assert.equal(count(s.reachability, "none"), 1);
    // An empty status is not a verdict either.
    assert.equal(count(s.openvex, "under_investigation"), 0);
  });

  it("matches severity case-insensitively, as the backend's filter does", () => {
    const s = summarizeFindings([f("high", "reachable", "affected"), f("Critical", "reachable", "affected")], 2);
    assert.equal(count(s.severity, "HIGH"), 1);
    assert.equal(count(s.severity, "CRITICAL"), 1);
  });

  it("keeps OpenVEX percents summing to 100, severity percents as shares of the sample", () => {
    const items = [
      ...Array.from({ length: 199 }, () => f("HIGH", "reachable", "affected")),
      f("LOW", "unresolved", "under_investigation"),
    ];
    const s = summarizeFindings(items, 200);
    assert.equal(s.openvex.reduce((a, p) => a + p.percent, 0), 100);
    // 199 of 200 is not all of them, so it never shows 100%.
    assert.equal(s.openvex.find((p) => p.key === "affected")?.percent, 99);
    assert.equal(s.severity.find((p) => p.key === "HIGH")?.percent, 99);
    assert.equal(s.severity.find((p) => p.key === "LOW")?.percent, 1);
    assert.equal(s.severity.find((p) => p.key === "MEDIUM")?.percent, 0);
  });

  it("marks a sample smaller than the total as windowed", () => {
    const s = summarizeFindings([f("HIGH", "reachable", "affected")], 3000);
    assert.equal(s.windowed, true);
    assert.equal(s.total, 3000);
    assert.equal(s.sample, 1);
  });

  it("handles no findings: all counts and percents zero", () => {
    const s = summarizeFindings([], 0);
    assert.equal(s.sample, 0);
    assert.equal(s.windowed, false);
    assert.ok(s.openvex.every((p) => p.count === 0 && p.percent === 0));
    assert.ok(s.severity.every((p) => p.count === 0 && p.percent === 0));
  });

  it("never reports a total below the items it was given", () => {
    assert.equal(summarizeFindings([f("HIGH", null, null), f("LOW", null, null)], 1).total, 2);
  });
});

describe("laterPageOffsets", () => {
  it("is empty when one page holds every finding", () => {
    assert.deepEqual(laterPageOffsets(0), []);
    assert.deepEqual(laterPageOffsets(FINDINGS_PAGE), []);
  });
  it("reads the rest up to the cap", () => {
    assert.deepEqual(laterPageOffsets(FINDINGS_PAGE + 1), [500]);
    assert.deepEqual(laterPageOffsets(1700), [500, 1000, 1500]);
    assert.deepEqual(laterPageOffsets(1_000_000), [500, 1000, 1500]);
    assert.equal((laterPageOffsets(1_000_000).length + 1) * FINDINGS_PAGE, FINDINGS_CAP);
  });
});

describe("formatDuration", () => {
  const at = (ms: number) => new Date(Date.parse("2026-12-28T10:00:00Z") + ms).toISOString();
  const start = at(0);
  it("formats each range", () => {
    assert.equal(formatDuration(start, at(850)), "850 ms");
    assert.equal(formatDuration(start, at(4200)), "4.2 s");
    assert.equal(formatDuration(start, at(4000)), "4 s");
    assert.equal(formatDuration(start, at(42_700)), "42 s");
    assert.equal(formatDuration(start, at(185_000)), "3 min 5 s");
    assert.equal(formatDuration(start, at(180_000)), "3 min");
    assert.equal(formatDuration(start, at(7_440_000)), "2 h 4 min");
    assert.equal(formatDuration(start, at(7_200_000)), "2 h");
  });
  it("is null for missing, invalid or reversed times", () => {
    assert.equal(formatDuration(start, null), null);
    assert.equal(formatDuration(undefined, start), null);
    assert.equal(formatDuration("not a date", start), null);
    assert.equal(formatDuration(at(1000), start), null);
  });
});

describe("mergeNotes", () => {
  it("merges lists without duplicates, in first-seen order", () => {
    assert.deepEqual(mergeNotes(["a", "b"], ["b", "c"]), ["a", "b", "c"]);
  });
  it("skips missing lists, non-strings and blank entries", () => {
    assert.deepEqual(mergeNotes(undefined, null, ["x", 3, null, "  ", { m: 1 }] as unknown[]), ["x"]);
  });
});
