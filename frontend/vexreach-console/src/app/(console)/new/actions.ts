"use server";

import { redirect } from "next/navigation";
import { apiPostWrite, isSafeId, writesEnabled } from "@/lib/backend";
import type { JobStatusResponse } from "@/lib/types";

export interface CreateState {
  error: string | null;
  /** What the user submitted, so the form can be shown again after an error. */
  values?: { target_path: string; flags: Record<string, boolean> };
}

const BOOL_FIELDS = [
  "enrich_osv",
  "extract_symbols",
  "analyze_python",
  "analyze_go",
  "attack_paths",
  "compute_risk",
  "emit_vex",
] as const;

/** Starts an asynchronous assessment on the backend, then opens its job page. */
export async function createAssessment(_prev: CreateState, form: FormData): Promise<CreateState> {
  // Re-checked here: a server action is reachable by POST even if the page hid the form.
  if (!writesEnabled()) {
    return { error: "Write actions are disabled on this console (VEXREACH_CONSOLE_ENABLE_WRITES)." };
  }

  const targetPath = String(form.get("target_path") ?? "").trim();
  const flags = Object.fromEntries(BOOL_FIELDS.map((f) => [f, form.get(f) === "on"]));
  const values = { target_path: targetPath.slice(0, 4096), flags };
  if (!targetPath || targetPath.length > 4096 || /[\0\r\n]/.test(targetPath)) {
    return { error: "Enter a target path on the backend host (max 4096 characters, single line).", values };
  }

  const body: Record<string, unknown> = { target_path: targetPath, async_execution: true, ...flags };

  const res = await apiPostWrite<JobStatusResponse>("api/v1/assessments", body);
  if (!res.ok) return { error: res.message, values };
  if (!res.data || !isSafeId(res.data.job_id)) {
    return { error: "The backend returned an unexpected job response.", values };
  }
  redirect(`/jobs/${encodeURIComponent(res.data.job_id)}`);
}
