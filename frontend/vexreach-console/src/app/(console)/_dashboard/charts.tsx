/**
 * Dashboard charts (server components, CSS-only motion; no tooltips: every value is printed).
 *
 * - OutcomeBar: one whole split into ≤ 4 parts → a tall segmented bar, status-coloured
 *   (completed / partial / failed), a legend with icon + name + count + share that lights
 *   up for the hovered block, and a table view.
 * - CoverageList: one ratio per pipeline stage → a meter list (name, bar, figure).
 */
import type { CSSProperties } from "react";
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
  const listed = parts.filter((p) => p.key !== "other" || p.count > 0);
  const drawn = parts.filter((p) => p.count > 0);
  const summary = listed.map((p) => `${OUTCOME_META[p.key].label} ${p.count} (${p.percent}%)`).join(", ");
  return (
    <figure className="vx-outcome">
      {/* Every value is in the legend below; hovering a block highlights its legend entry. */}
      <div className="vx-seg-bar" role="img" aria-label={`Scan outcomes of ${total} assessments: ${summary}`}>
        {drawn.map((p, i) => {
          const meta = OUTCOME_META[p.key];
          return (
            <span
              key={p.key}
              data-k={p.key}
              className={`vx-seg vx-seg-${meta.tone}`}
              style={{ flexGrow: p.count, animationDelay: `${200 + i * 110}ms` }}
              title={`${meta.label}: ${p.count} of ${total} (${p.percent}%)`}
            >
              <span className="vx-seg-label">{p.percent}%</span>
            </span>
          );
        })}
      </div>
      <figcaption>
        <ul className="mt-3 flex flex-wrap gap-x-1.5 gap-y-1 text-xs text-mist-400">
          {listed.map((p) => {
            const meta = OUTCOME_META[p.key];
            return (
              <li key={p.key} data-k={p.key} className="vx-legend-item">
                <span className={`vx-swatch vx-seg-${meta.tone}`} aria-hidden="true" />
                <StatusIcon tone={meta.tone} />
                <span className="text-mist-300">{meta.label}</span>
                <span className="tabular-nums text-mist-200">{p.count}</span>
                {/* mist-400: stays above 4.5:1 on the highlighted entry too */}
                <span className="tabular-nums text-mist-400">· {p.percent}%</span>
              </li>
            );
          })}
        </ul>
        <details className="vx-tableview mt-3">
          <summary>Show as table</summary>
          <table className="mt-2 w-full text-xs">
            <thead>
              <tr className="text-left text-mist-500">
                <th className="py-1 font-medium">Outcome</th>
                <th className="py-1 text-right font-medium">Assessments</th>
                <th className="py-1 text-right font-medium">Share</th>
              </tr>
            </thead>
            <tbody className="text-mist-300">
              {listed.map((p) => (
                <tr key={p.key} className="border-t border-white/[0.05]">
                  <td className="py-1">{OUTCOME_META[p.key].label}</td>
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
