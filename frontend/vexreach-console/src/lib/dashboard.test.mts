// Run with `npm test` (node --test; Node 24 runs TypeScript directly). No dependencies.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  asReadiness,
  basename,
  checkLabel,
  computeDashboard,
  DAY_MS,
  dashboardHref,
  formatCount,
  isPageShape,
  matchDisplay,
  ratioPercent,
  relativeTime,
  shortId,
  tableSource,
  wholePercents,
} from "./dashboard.ts";
import type { AssessmentSummaryItem } from "./types.ts";

const NOW = Date.parse("2026-12-27T12:00:00Z");

function item(over: Partial<AssessmentSummaryItem> & { daysAgo?: number } = {}): AssessmentSummaryItem {
  const { daysAgo = 0, ...rest } = over;
  return {
    assessment_id: `a${Math.random().toString(36).slice(2, 8)}`,
    target_path: "/srv/app",
    scan_status: "completed",
    sbom_completeness: "complete",
    packages_count: 10,
    vulnerabilities_count: 3,
    has_intelligence: true,
    has_reachability: true,
    has_attack_paths: false,
    has_risk: false,
    has_openvex: false,
    scan_started_at: new Date(NOW - daysAgo * DAY_MS).toISOString(),
    scan_completed_at: null,
    ...rest,
  };
}

describe("wholePercents", () => {
  it("always sums to 100 for a non-empty whole", () => {
    for (const counts of [[1, 1, 1], [2, 1, 0], [7, 2, 1], [1, 0, 0], [333, 333, 334], [1, 2, 3, 4, 5]]) {
      assert.equal(wholePercents(counts).reduce((a, b) => a + b, 0), 100, String(counts));
    }
  });
  it("is all zeros for an empty whole", () => {
    assert.deepEqual(wholePercents([0, 0, 0]), [0, 0, 0]);
  });
  it("gives the remainder to the largest fractions, ties to the first", () => {
    assert.deepEqual(wholePercents([1, 1, 1]), [34, 33, 33]);
  });
  it("never shows 100% for a part that is not the whole, or 0% for one that is not empty", () => {
    // Plain largest-remainder rounding would give [100, 0, 0, 0] here.
    assert.deepEqual(wholePercents([199, 0, 1, 0]), [99, 0, 1, 0]);
    // Three parts of 0.5% each get 1%; the excess comes off the largest part.
    assert.deepEqual(wholePercents([197, 1, 1, 1]), [97, 1, 1, 1]);
    assert.deepEqual(wholePercents([0, 5, 0, 0]), [0, 100, 0, 0]);
  });
  it("keeps its guarantees for every mix of four parts", () => {
    const steps = [0, 1, 2, 5, 50, 199];
    let checked = 0;
    for (const a of steps)
      for (const b of steps)
        for (const c of steps)
          for (const d of steps) {
            const counts = [a, b, c, d];
            const total = a + b + c + d;
            const pct = wholePercents(counts);
            const label = String(counts);
            assert.equal(pct.reduce((x, y) => x + y, 0), total > 0 ? 100 : 0, label);
            counts.forEach((n, i) => {
              assert.equal(pct[i] === 0, n === 0, `zero iff empty: ${label}`);
              assert.equal(pct[i] === 100, total > 0 && n === total, `100 iff whole: ${label}`);
              counts.forEach((m, j) => {
                if (n > m) assert.ok(pct[i] >= pct[j], `larger count, smaller percent: ${label}`);
              });
            });
            checked++;
          }
    assert.equal(checked, 1296);
  });
});

describe("ratioPercent", () => {
  it("reaches 100 only when complete and 0 only when empty", () => {
    assert.equal(ratioPercent(199, 200), 99);
    assert.equal(ratioPercent(200, 200), 100);
    assert.equal(ratioPercent(1, 200), 1);
    assert.equal(ratioPercent(1, 1000), 1);
    assert.equal(ratioPercent(0, 200), 0);
    assert.equal(ratioPercent(2, 3), 67);
  });
  it("is 0 for an empty or invalid whole", () => {
    assert.equal(ratioPercent(0, 0), 0);
    assert.equal(ratioPercent(5, 0), 0);
    assert.equal(ratioPercent(1, Number.NaN), 0);
  });
});

describe("computeDashboard", () => {
  it("handles no assessments without NaN", () => {
    const s = computeDashboard([], 0, NOW);
    assert.equal(s.total, 0);
    assert.equal(s.sample, 0);
    assert.equal(s.windowed, false);
    assert.equal(s.latest, null);
    assert.deepEqual(s.trend, []);
    assert.ok(s.outcomes.every((o) => o.count === 0 && o.percent === 0));
    assert.ok(s.coverage.every((c) => c.count === 0 && c.percent === 0));
    assert.deepEqual(s.lastWeek, { count: 0, atLeast: false });
  });

  it("counts scan outcomes, with unknown statuses as other", () => {
    const items = [
      item({ scan_status: "completed" }),
      item({ scan_status: "completed" }),
      item({ scan_status: "partial" }),
      item({ scan_status: "failed" }),
      item({ scan_status: "exploded" }),
    ];
    const s = computeDashboard(items, items.length, NOW);
    const by = Object.fromEntries(s.outcomes.map((o) => [o.key, o.count]));
    assert.deepEqual(by, { completed: 2, partial: 1, failed: 1, other: 1 });
    assert.equal(s.outcomes.reduce((a, o) => a + o.percent, 0), 100);
  });

  it("counts complete SBOMs and pipeline-stage coverage", () => {
    const items = [
      item({ sbom_completeness: "complete", has_openvex: true }),
      item({ sbom_completeness: "incomplete", has_reachability: false }),
      item({ sbom_completeness: "failed", has_intelligence: false, has_reachability: false }),
    ];
    const s = computeDashboard(items, 3, NOW);
    assert.equal(s.sbomComplete, 1);
    assert.equal(s.sbomPercent, 33);
    const cov = Object.fromEntries(s.coverage.map((c) => [c.short, c.count]));
    assert.deepEqual(cov, { intel: 2, reach: 1, paths: 0, risk: 0, vex: 1 });
    assert.equal(s.coverage.find((c) => c.short === "intel")?.percent, 67);
  });

  it("counts the last 7 days exactly when the window reaches back far enough", () => {
    const items = [item({ daysAgo: 0 }), item({ daysAgo: 6.9 }), item({ daysAgo: 7.1 }), item({ daysAgo: 30 })];
    assert.deepEqual(computeDashboard(items, 500, NOW).lastWeek, { count: 2, atLeast: false });
  });

  it("marks the last-7-days count as a lower bound when every windowed item is recent", () => {
    const items = [item({ daysAgo: 1 }), item({ daysAgo: 2 })];
    assert.deepEqual(computeDashboard(items, 500, NOW).lastWeek, { count: 2, atLeast: true });
    // Not windowed: the count is exact even though everything is recent.
    assert.deepEqual(computeDashboard(items, 2, NOW).lastWeek, { count: 2, atLeast: false });
  });

  it("ignores unparseable dates", () => {
    const s = computeDashboard([item({ scan_started_at: "not a date" }), item({ daysAgo: 1 })], 2, NOW);
    assert.equal(s.lastWeek.count, 1);
  });

  it("orders the trend oldest to newest and keeps at most 12 points", () => {
    const items = Array.from({ length: 15 }, (_, i) => item({ vulnerabilities_count: i, daysAgo: i }));
    const s = computeDashboard(items, 15, NOW);
    assert.equal(s.trend.length, 12);
    assert.deepEqual(
      s.trend.map((p) => p.value),
      [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    );
    assert.equal(s.latest?.vulnerabilities_count, 0);
  });

  it("takes vulnerability matches from completed scans only", () => {
    // Newest first. A failed scan stores no vulnerabilities: its 0 is missing data.
    const items = [
      item({ assessment_id: "f", scan_status: "failed", vulnerabilities_count: 0 }),
      item({ assessment_id: "c1", scan_status: "completed", vulnerabilities_count: 5 }),
      item({ assessment_id: "p", scan_status: "partial", vulnerabilities_count: 2 }),
      item({ assessment_id: "c2", scan_status: "completed", vulnerabilities_count: 7 }),
    ];
    const s = computeDashboard(items, items.length, NOW);
    assert.equal(s.latest?.assessment_id, "f");
    assert.equal(s.latestCompleted?.assessment_id, "c1");
    assert.deepEqual(
      s.trend.map((p) => [p.id, p.value]),
      [
        ["c2", 7],
        ["c1", 5],
      ],
    );
  });

  it("has no latest completed scan or trend when none completed", () => {
    const s = computeDashboard([item({ scan_status: "failed" }), item({ scan_status: "partial" })], 2, NOW);
    assert.equal(s.latestCompleted, null);
    assert.deepEqual(s.trend, []);
  });

  it("never reports a total smaller than what it was given", () => {
    const s = computeDashboard([item(), item()], 1, NOW);
    assert.equal(s.total, 2);
    assert.equal(s.windowed, false);
  });
});

describe("formatting", () => {
  it("formats counts in full below ten thousand, compact above", () => {
    assert.equal(formatCount(0), "0");
    assert.equal(formatCount(1284), "1,284");
    assert.equal(formatCount(9999), "9,999");
    assert.equal(formatCount(12_900), "12.9K");
    assert.equal(formatCount(1_200_000), "1.2M");
    assert.equal(formatCount(Number.NaN), "—");
  });

  it("formats relative times", () => {
    const ago = (ms: number) => new Date(NOW - ms).toISOString();
    assert.equal(relativeTime(ago(20_000), NOW), "just now");
    assert.equal(relativeTime(new Date(NOW + 60_000).toISOString(), NOW), "just now");
    assert.equal(relativeTime(ago(5 * 60_000), NOW), "5 min ago");
    assert.equal(relativeTime(ago(3 * 3_600_000), NOW), "3 h ago");
    assert.equal(relativeTime(ago(DAY_MS), NOW), "1 day ago");
    assert.equal(relativeTime(ago(2 * DAY_MS), NOW), "2 days ago");
    assert.equal(relativeTime(ago(45 * DAY_MS), NOW), "12 Nov 2026");
    assert.equal(relativeTime("garbage", NOW), "—");
    assert.equal(relativeTime(null, NOW), "—");
  });

  it("takes the last segment of POSIX and Windows paths", () => {
    assert.equal(basename("/srv/app/"), "app");
    assert.equal(basename("C:\\work\\repo"), "repo");
    assert.equal(basename("repo"), "repo");
    assert.equal(basename(""), "");
    assert.equal(basename(null), "");
  });
});

describe("attention list", () => {
  it("keeps the newest three scans that did not complete, in order", () => {
    const items = [
      item({ assessment_id: "n1", scan_status: "completed" }),
      item({ assessment_id: "n2", scan_status: "failed" }),
      item({ assessment_id: "n3", scan_status: "partial" }),
      item({ assessment_id: "n4", scan_status: "completed" }),
      item({ assessment_id: "n5", scan_status: "cancelled" }),
      item({ assessment_id: "n6", scan_status: "failed" }),
    ];
    assert.deepEqual(
      computeDashboard(items, items.length, NOW).attention.map((a) => a.assessment_id),
      ["n2", "n3", "n5"],
    );
  });
  it("is empty when every scan completed", () => {
    assert.deepEqual(computeDashboard([item(), item()], 2, NOW).attention, []);
  });
});

describe("shortId and checkLabel", () => {
  it("shortens UUIDs to 8 characters and leaves other ids alone", () => {
    assert.equal(shortId("738b42c8-3548-44f3-b322-48c1e89af9ed"), "738b42c8");
    assert.equal(shortId("738B42C8-3548-44F3-B322-48C1E89AF9ED"), "738B42C8");
    assert.equal(shortId("job-42"), "job-42");
    assert.equal(shortId("738b42c8-3548-44f3-b322-48c1e89af9ed-x"), "738b42c8-3548-44f3-b322-48c1e89af9ed-x");
  });
  it("names known readiness checks and humanizes unknown ones", () => {
    assert.equal(checkLabel("sqlite_storage"), "SQLite storage");
    assert.equal(checkLabel("evidence_dir"), "Evidence directory");
    // The backend's check is true when auth is off too: it says the settings are valid.
    assert.equal(checkLabel("auth_configured"), "Auth settings valid");
    assert.equal(checkLabel("queue_depth_ok"), "Queue depth ok");
    assert.equal(checkLabel("toString"), "ToString");
    assert.equal(checkLabel(""), "");
  });
});

describe("dashboardHref", () => {
  it("links to the table, keeping the filter only when one is set", () => {
    assert.equal(dashboardHref(0, undefined), "/#assessments");
    assert.equal(dashboardHref(0, ""), "/#assessments");
    assert.equal(dashboardHref(0, "failed"), "/?scan_status=failed#assessments");
    assert.equal(dashboardHref(50, "failed"), "/?scan_status=failed&offset=50#assessments");
    assert.equal(dashboardHref(50, undefined), "/?offset=50#assessments");
    assert.equal(dashboardHref(0, "a b&c"), "/?scan_status=a+b%26c#assessments");
  });
});

describe("response shapes", () => {
  it("accepts a backend readiness body and normalizes it", () => {
    assert.deepEqual(
      asReadiness({ status: "degraded", checks: { sqlite_storage: true, evidence_dir: false }, extra: 1 }),
      {
        status: "degraded",
        storage_writable: false,
        output_dir_accessible: false,
        checks: { sqlite_storage: true, evidence_dir: false },
      },
    );
    assert.equal(
      asReadiness({ status: "ready", storage_writable: true, output_dir_accessible: true, checks: {} })?.storage_writable,
      true,
    );
  });
  it("rejects readiness bodies of another shape, such as a gateway's 503 page", () => {
    for (const body of [
      null,
      "Service Unavailable",
      [],
      { message: "Service Unavailable" },
      { status: "ok", checks: {} },
      { status: "ready" },
      { status: "ready", checks: [] },
      { status: "ready", checks: { sqlite_storage: "yes" } },
    ]) {
      assert.equal(asReadiness(body), null, JSON.stringify(body));
    }
  });
  it("keeps a check named __proto__ as an ordinary entry", () => {
    const r = asReadiness(JSON.parse('{"status":"degraded","checks":{"__proto__":false}}'));
    assert.deepEqual(Object.entries(r?.checks ?? {}), [["__proto__", false]]);
  });
  it("recognizes a paginated list", () => {
    assert.equal(isPageShape({ total: 3, items: [] }), true);
    assert.equal(isPageShape({ total: "3", items: [] }), false);
    assert.equal(isPageShape({ total: 3 }), false);
    assert.equal(isPageShape({ total: Number.POSITIVE_INFINITY, items: [] }), false);
    assert.equal(isPageShape({ total: 3, items: {} }), false);
    assert.equal(isPageShape(null), false);
    assert.equal(isPageShape([]), false);
  });
});

describe("tableSource", () => {
  const win = (items: number, total: number) => ({ ok: true as const, items, total });
  it("uses the table's own request when there is one", () => {
    assert.equal(tableSource({ own: { ok: true }, window: win(200, 500), offset: 0, pageSize: 20 }), "own");
    // The window failed but the filtered list loaded: show it.
    assert.equal(tableSource({ own: { ok: true }, window: { ok: false }, offset: 0, pageSize: 20 }), "own");
    // The window loaded but the table's request failed: the table shows that one error.
    assert.equal(tableSource({ own: { ok: false }, window: win(200, 500), offset: 0, pageSize: 20 }), "own");
  });
  it("reports a failure once: no table when every list request failed", () => {
    assert.equal(tableSource({ own: { ok: false }, window: { ok: false }, offset: 0, pageSize: 20 }), "none");
    assert.equal(tableSource({ own: null, window: { ok: false }, offset: 0, pageSize: 20 }), "none");
  });
  it("slices the window when it holds the page, and fetches when it came back short", () => {
    assert.equal(tableSource({ own: null, window: win(200, 500), offset: 180, pageSize: 20 }), "window");
    assert.equal(tableSource({ own: null, window: win(3, 3), offset: 0, pageSize: 20 }), "window");
    // The backend returned fewer than asked although it holds more: ask for the page itself.
    assert.equal(tableSource({ own: null, window: win(50, 500), offset: 40, pageSize: 20 }), "fetch");
  });
});

describe("matchDisplay", () => {
  it("shows completed counts as they are", () => {
    assert.deepEqual(matchDisplay("completed", 7), { text: "7", note: "none" });
    assert.deepEqual(matchDisplay("completed", 0), { text: "0", note: "none" });
  });
  it("shows no number for a failed scan, whose 0 is missing data", () => {
    assert.deepEqual(matchDisplay("failed", 0), { text: "—", note: "failed" });
  });
  it("shows other unfinished scans as a lower bound", () => {
    assert.deepEqual(matchDisplay("partial", 0), { text: "≥0", note: "partial" });
    assert.deepEqual(matchDisplay("running", 4), { text: "≥4", note: "partial" });
  });
});
