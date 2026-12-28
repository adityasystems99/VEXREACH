"use client";

import { useActionState } from "react";
import { createAssessment, type CreateState } from "./actions";

const OPTIONS: { name: string; label: string; hint: string; defaultChecked: boolean }[] = [
  { name: "analyze_python", label: "Python static reachability", hint: "AST call graph, never imports target code", defaultChecked: true },
  { name: "analyze_go", label: "Go static reachability", hint: "Go worker AST analysis", defaultChecked: true },
  { name: "compute_risk", label: "Contextual risk", hint: "Prioritisation only; never changes a verdict", defaultChecked: true },
  { name: "emit_vex", label: "Emit OpenVEX", hint: "Deterministic policy, fail-closed", defaultChecked: true },
  { name: "enrich_osv", label: "OSV enrichment", hint: "Queries OSV.dev for advisory intelligence", defaultChecked: false },
  { name: "extract_symbols", label: "Extract candidate symbols", hint: "From advisories and patches (untrusted input)", defaultChecked: false },
  { name: "attack_paths", label: "Attack path intelligence", hint: "Heuristic; informational only", defaultChecked: false },
];

export function NewAssessmentForm() {
  const [state, action, pending] = useActionState<CreateState, FormData>(createAssessment, { error: null });

  return (
    <form action={action} className="space-y-5">
      <label className="block space-y-1.5">
        <span className="text-sm text-mist-300">Target path</span>
        <input
          type="text"
          name="target_path"
          required
          maxLength={4096}
          placeholder="/srv/checkouts/my-service"
          defaultValue={state.values?.target_path ?? ""}
          className="w-full font-mono"
        />
        <span className="block text-xs text-mist-500">
          A directory on the <em>backend</em> host. It must exist and must not be a symlink.
        </span>
      </label>

      <fieldset className="grid gap-2 sm:grid-cols-2">
        {OPTIONS.map((o) => (
          <label
            key={o.name}
            className="flex cursor-pointer items-start gap-2.5 rounded-md border border-surface-800 bg-surface-900/50 p-3 hover:border-surface-700"
          >
            <input type="checkbox" name={o.name} defaultChecked={state.values ? Boolean(state.values.flags[o.name]) : o.defaultChecked} className="mt-0.5 accent-violet-400" />
            <span>
              <span className="block text-sm text-mist-200">{o.label}</span>
              <span className="block text-xs text-mist-500">{o.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>

      {state.error && (
        <p role="alert" className="rounded-md border border-signal-red/40 bg-signal-red/5 px-3 py-2 text-sm text-red-200">
          {state.error}
        </p>
      )}

      <button
        type="submit"
        disabled={pending}
        className="vx-btn-primary disabled:pointer-events-none disabled:opacity-50"
      >
        {pending ? "Starting…" : "Start assessment"}
      </button>
    </form>
  );
}
