import Link from "next/link";
import { notFound } from "next/navigation";
import { apiGet, redactPaths, routeId } from "@/lib/backend";
import { formatDate } from "@/lib/format";
import type { JobStatusResponse } from "@/lib/types";
import { AutoRefresh } from "@/components/AutoRefresh";
import { ApiError, Card, Pill } from "@/components/ui";

export const dynamic = "force-dynamic";

export default async function JobPage({ params }: { params: Promise<{ id: string }> }) {
  const { id: rawId } = await params;
  const id = routeId(rawId);
  if (!id) notFound();

  const res = await apiGet<JobStatusResponse>(`api/v1/jobs/${encodeURIComponent(id)}`);
  if (!res.ok) {
    // Rate limiting, a backend restart or a timeout are temporary: keep polling, more slowly.
    const transient =
      res.reason === "unreachable" ||
      (res.reason === "http" && (res.status === 429 || (res.status ?? 0) >= 500));
    return (
      <div className="mx-auto max-w-2xl space-y-3">
        {transient && <AutoRefresh intervalMs={6000} />}
        <ApiError result={res} what={`job ${id}`} />
        {transient && <p className="text-xs text-slate-500">Retrying every few seconds…</p>}
      </div>
    );
  }
  const job = res.data;
  const active = job.status === "queued" || job.status === "running";

  return (
    <div className="mx-auto max-w-2xl space-y-4">
      {active && <AutoRefresh intervalMs={3000} />}
      <Card title="Assessment job">
        <dl className="grid grid-cols-[8rem_1fr] gap-y-2 text-sm">
          <dt className="text-slate-500">Job</dt>
          <dd className="font-mono text-xs">{job.job_id}</dd>
          <dt className="text-slate-500">Status</dt>
          <dd className="flex items-center gap-2">
            <Pill value={job.status} />
            {active && <span className="text-xs text-slate-500">refreshing…</span>}
          </dd>
          <dt className="text-slate-500">Target</dt>
          <dd className="break-all font-mono text-xs text-slate-400">{job.target_path}</dd>
          <dt className="text-slate-500">Created</dt>
          <dd className="text-xs">{formatDate(job.created_at)}</dd>
          <dt className="text-slate-500">Started</dt>
          <dd className="text-xs">{formatDate(job.started_at)}</dd>
          <dt className="text-slate-500">Completed</dt>
          <dd className="text-xs">{formatDate(job.completed_at)}</dd>
          {job.error && (
            <>
              <dt className="text-slate-500">Error</dt>
              {/* str(exc) from the backend pipeline: mask file paths like every other backend message. */}
              <dd className="text-xs text-red-300">{redactPaths(job.error)}</dd>
            </>
          )}
        </dl>
        {job.assessment_id && (
          <Link
            href={`/assessments/${encodeURIComponent(job.assessment_id)}`}
            className="mt-5 inline-block rounded-md bg-signal-blue px-4 py-2 text-sm font-medium text-graphite hover:bg-sky-300"
          >
            Open assessment {job.assessment_id}
          </Link>
        )}
      </Card>
    </div>
  );
}
