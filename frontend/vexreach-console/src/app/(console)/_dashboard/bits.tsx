/** Small dashboard pieces: status chips, filter chips, the stage pipeline and the attention list. */
import Link from "next/link";
import { basename, relativeTime, shortId, STAGES } from "@/lib/dashboard";
import type { AssessmentSummaryItem } from "@/lib/types";
import { Pill, StatusIcon, type Tone } from "@/components/ui";

export function StatusChip({ tone, label, value }: { tone: Tone; label: string; value: string }) {
  return (
    <li className="vx-chip">
      <StatusIcon tone={tone} />
      <span className="text-mist-400">{label}</span>
      <span className="font-medium text-mist-200">{value}</span>
    </li>
  );
}

/** Plain links (work without JavaScript); the selected filter carries aria-current="true". */
export function FilterChips({
  options,
  current,
  href,
}: {
  options: { value: string | undefined; label: string }[];
  current: string | undefined;
  href: (value: string | undefined) => string;
}) {
  return (
    <nav aria-label="Filter by scan status" className="vx-filter">
      {options.map((o) => (
        <Link key={o.label} href={href(o.value)} aria-current={o.value === current ? "true" : undefined} scroll={false}>
          {o.label}
        </Link>
      ))}
    </nav>
  );
}

/** Five pipeline stages as connected nodes: filled = done, hollow = not run. */
export function StagePipeline({ item }: { item: AssessmentSummaryItem }) {
  const stages = STAGES.map((s) => ({ ...s, on: item[s.key] === true }));
  const summary = stages.map((s) => `${s.label} ${s.on ? "done" : "not run"}`).join(", ");
  return (
    <span className="vx-stages" role="img" aria-label={`Stages: ${summary}`}>
      {stages.map((s) => (
        <span key={s.key} className={s.on ? "vx-stage is-on" : "vx-stage"} title={`${s.label}: ${s.on ? "done" : "not run"}`} />
      ))}
    </span>
  );
}

export function StageLegend() {
  return (
    <p className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-mist-500">
      <span className="inline-flex items-center gap-1.5">
        <span className="vx-stage is-on" aria-hidden="true" /> done
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span className="vx-stage" aria-hidden="true" /> not run
      </span>
      <span>Stages, in order: {STAGES.map((s) => s.label.toLowerCase()).join(" → ")}</span>
    </p>
  );
}

/** The newest scans that did not complete (partial, failed or unknown), each linking to its assessment. */
export function AttentionList({ items, now }: { items: AssessmentSummaryItem[]; now: number }) {
  return (
    <div className="mt-5 border-t border-white/[0.06] pt-4">
      <h3 className="text-xs font-medium text-mist-400">Latest not completed</h3>
      {items.length ? (
        <ul className="mt-2 space-y-0.5">
          {items.map((a) => (
            <li key={a.assessment_id}>
              <Link href={`/assessments/${encodeURIComponent(a.assessment_id)}`} className="vx-attn group">
                <Pill value={a.scan_status} />
                <span className="min-w-0 flex-1 truncate text-sm text-mist-200" title={a.target_path}>
                  {basename(a.target_path) || a.target_path}
                </span>
                <span className="hidden font-mono text-[11px] text-mist-500 sm:inline">{shortId(a.assessment_id)}</span>
                <span className="whitespace-nowrap text-xs text-mist-400">{relativeTime(a.scan_started_at, now)}</span>
                <span aria-hidden="true" className="text-mist-500 transition-transform group-hover:translate-x-0.5 group-hover:text-ink">
                  →
                </span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 flex items-center gap-2 text-sm text-mist-400">
          <StatusIcon tone="good" />
          Every scan here completed.
        </p>
      )}
    </div>
  );
}
