/**
 * Charts for the dashboard and the assessment page (server components, CSS-only motion; no tooltips: every value is printed).
 *
 * - SegmentBar: one whole split into a few parts → a tall segmented bar, status-coloured, a
 *   legend with icon + name + count + share that lights up for the hovered block, and a
 *   table view. OutcomeBar is the dashboard's (completed / partial / failed); the
 *   assessment page uses it for OpenVEX statuses.
 * - CoverageList: one ratio per pipeline stage → a meter list (name, bar, figure).
 * - CountList: counts against one whole → label, meter, count and share per row.
 */
import type { CSSProperties, ReactNode } from "react";
import type { Part, ScanOutcome, StageKey } from "@/lib/dashboard";
import { StatusIcon, type Tone } from "@/components/ui";

const OUTCOME_META: Record<ScanOutcome, { label: string; tone: Tone }> = {
  completed: { label: "Completed", tone: "good" },
  partial: { label: "Partial", tone: "warn" },
  failed: { label: "Failed", tone: "bad" },
  other: { label: "Other", tone: "muted" },
};

export function OutcomeBar({ parts }: { parts: Part<ScanOutcome>[] }) {
  const total = parts.reduce((a, p) => a + p.count, 0);
  return (
    <SegmentBar
      caption={`Scan outcomes of ${total} assessments`}
      column="Outcome"
      unit="Assessments"
      parts={parts
        .filter((p) => p.key !== "other" || p.count > 0)
        .map((p) => ({ ...p, label: OUTCOME_META[p.key].label, tone: OUTCOME_META[p.key].tone }))}
    />
  );
}

export interface Segment {
  key: string;
  label: string;
  tone: Tone;
  count: number;
  /** Whole percent; the parts of one bar add up to 100 (see wholePercents). */
  percent: number;
  /** Hatched fill, for a part whose tone a neighbour shares. */
  texture?: boolean;
}

/**
 * One whole split into parts: a tall segmented bar, a legend (icon + name + count + share)
 * whose entry lights up for the hovered block and the other way round, and a table view.
 * Every part passed is listed; only non-empty ones are drawn.
 */
export function SegmentBar({ parts, caption, column, unit }: { parts: Segment[]; caption: string; column: string; unit: string }) {
  const total = parts.reduce((a, p) => a + p.count, 0);
  const summary = parts.map((p) => `${p.label} ${p.count} (${p.percent}%)`).join(", ");
  // data-i links a block to its legend entry (see .vx-outcome in globals.css).
  const indexed = parts.map((p, i) => ({ ...p, i }));
  return (
    <figure className="vx-outcome">
      {/* Every value is in the legend below; hovering a block highlights its legend entry. */}
      <div className="vx-seg-bar" role="img" aria-label={`${caption}: ${summary}`}>
        {indexed
          .filter((p) => p.count > 0)
          .map((p, n) => (
            <span
              key={p.key}
              data-i={p.i}
              className={`vx-seg vx-seg-${p.tone} ${p.texture ? "vx-seg-tex" : ""}`}
              style={{ flexGrow: p.count, animationDelay: `${200 + n * 110}ms` }}
              title={`${p.label}: ${p.count} of ${total} (${p.percent}%)`}
            >
              <span className="vx-seg-label">{p.percent}%</span>
            </span>
          ))}
      </div>
      <figcaption>
        <ul className="mt-3 flex flex-wrap gap-x-1.5 gap-y-1 text-xs text-mist-400">
          {indexed.map((p) => (
            <li key={p.key} data-i={p.i} className="vx-legend-item">
              <span className={`vx-swatch vx-seg-${p.tone} ${p.texture ? "vx-seg-tex" : ""}`} aria-hidden="true" />
              <StatusIcon tone={p.tone} />
              <span className="text-mist-300">{p.label}</span>
              <span className="tabular-nums text-mist-200">{p.count}</span>
              {/* mist-400: stays above 4.5:1 on the highlighted entry too */}
              <span className="tabular-nums text-mist-400">· {p.percent}%</span>
            </li>
          ))}
        </ul>
        <details className="vx-tableview mt-3">
          <summary>Show as table</summary>
          <table className="mt-2 w-full text-xs">
            <thead>
              <tr className="text-left text-mist-500">
                <th className="py-1 font-medium">{column}</th>
                <th className="py-1 text-right font-medium">{unit}</th>
                <th className="py-1 text-right font-medium">Share</th>
              </tr>
            </thead>
            <tbody className="text-mist-300">
              {parts.map((p) => (
                <tr key={p.key} className="border-t border-white/[0.05]">
                  <td className="py-1">{p.label}</td>
                  <td className="py-1 text-right tabular-nums">{p.count}</td>
                  <td className="py-1 text-right tabular-nums">{p.percent}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </figcaption>
    </figure>
  );
}

/**
 * Counts against one whole, one row each: a label (usually a status pill), a meter and the
 * count with its share. Every value is printed, so the list is its own table view.
 */
export function CountList({
  rows,
  whole,
  label,
  unit,
}: {
  rows: { key: string; name: string; label: ReactNode; count: number; percent: number }[];
  whole: number;
  label: string;
  unit: string;
}) {
  return (
    <ul className="space-y-3" aria-label={label}>
      {rows.map((r, i) => (
        <li key={r.key} className="vx-count-row">
          <span className="vx-count-name min-w-0">{r.label}</span>
          <span
            className="vx-meter vx-count-bar"
            role="meter"
            aria-label={r.name}
            aria-valuemin={0}
            aria-valuemax={whole}
            aria-valuenow={r.count}
            aria-valuetext={`${r.count} of ${whole} ${unit} (${r.percent}%)`}
          >
            {r.count > 0 && (
              <span
                className="vx-meter-fill"
                style={{ width: `${r.percent}%`, animationDelay: `${250 + i * 70}ms` } as CSSProperties}
              />
            )}
          </span>
          <span className="vx-count-figure text-right text-sm tabular-nums">
            <span className="font-semibold text-ink">{r.count}</span>
            <span className="ml-1.5 text-xs text-mist-400">{r.percent}%</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

export function CoverageList({
  rows,
  sample,
}: {
  rows: (Part<StageKey> & { label: string })[];
  sample: number;
}) {
  return (
    <ol className="vx-steps space-y-4" aria-label="Pipeline stages, in order">
      {rows.map((r, i) => (
        <li key={r.key} className="vx-step-row">
          <span className={`vx-step ${r.count > 0 ? "is-on" : ""}`} aria-hidden="true">
            {i + 1}
          </span>
          <span className="vx-step-name min-w-0">
            <span className="block truncate text-sm text-mist-200">{r.label}</span>
            <span className="block text-[11px] tabular-nums text-mist-500">
              {r.count} of {sample}
            </span>
          </span>
          <span
            className="vx-meter vx-step-bar"
            role="meter"
            aria-label={`${r.label} coverage`}
            aria-valuemin={0}
            aria-valuemax={sample}
            aria-valuenow={r.count}
            aria-valuetext={`${r.count} of ${sample} assessments (${r.percent}%)`}
          >
            <span
              className="vx-meter-fill"
              style={{ width: `${r.percent}%`, animationDelay: `${250 + i * 90}ms` } as CSSProperties}
            />
          </span>
          <span className="vx-step-figure text-right text-sm font-semibold tabular-nums text-ink">{r.percent}%</span>
        </li>
      ))}
    </ol>
  );
}
