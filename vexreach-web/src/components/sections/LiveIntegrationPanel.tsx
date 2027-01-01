"use client";

import { Activity, AlertTriangle, CheckCircle2, RefreshCw, Server } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  probeVexReachBackend,
  type BackendHealthStatus,
  type BackendReadiness,
  type LiveAssessmentSummary,
  type LiveIntegrationItem,
  type LivePolicySummary,
  type LiveVulnerabilityItem,
} from "@/lib/vexreach-api";

interface LiveIntegrationPanelProps {
  onStatusChange?: (connected: boolean) => void;
}

export function LiveIntegrationPanel({ onStatusChange }: LiveIntegrationPanelProps) {
  const [loading, setLoading] = useState(true);
  const [health, setHealth] = useState<BackendHealthStatus | null>(null);
  const [assessments, setAssessments] = useState<LiveAssessmentSummary[]>([]);
  const [integrations, setIntegrations] = useState<LiveIntegrationItem[]>([]);
  const [findings, setFindings] = useState<LiveVulnerabilityItem[]>([]);
  const [readiness, setReadiness] = useState<BackendReadiness | null>(null);
  const [policy, setPolicy] = useState<LivePolicySummary | null>(null);

  const runProbe = useCallback(async () => {
    setLoading(true);
    const data = await probeVexReachBackend();
    setHealth(data.health);
    setAssessments(data.assessments);
    setIntegrations(data.integrations);
    setFindings(data.sampleFindings);
    setReadiness(data.readiness);
    setPolicy(data.policy);
    onStatusChange?.(data.health.connected);
    setLoading(false);
  }, [onStatusChange]);

  useEffect(() => {
    void runProbe();
  }, [runProbe]);

  return (
    <section
      id="integration"
      aria-label="Backend API Integration Status"
      className="border-b border-slate-800/80 bg-navy-950/50 py-20"
    >
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
              Web Frontend -&gt; Same-Origin Read-Only Proxy -&gt; FastAPI v1
            </div>
            <h2 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-signal-ice">
              Separated API Adapter &amp; Live Telemetry
            </h2>
          </div>

          <button
            type="button"
            onClick={() => void runProbe()}
            disabled={loading}
            className="inline-flex items-center gap-2 border border-signal-blue/60 bg-signal-blue/10 px-4 py-2 font-mono text-xs uppercase tracking-wider text-signal-ice transition hover:bg-signal-blue/20 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Re-probe Backend API</span>
          </button>
        </div>

        {/* Live Connection Telemetry Frame */}
        <div className="mt-8 border border-slate-800 bg-graphite p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="flex items-center gap-3">
              {health?.connected ? (
                <CheckCircle2 className="h-5 w-5 text-signal-emerald" />
              ) : (
                <AlertTriangle className="h-5 w-5 text-signal-amber" />
              )}
              <div>
                <div className="font-mono text-sm font-medium text-signal-ice">
                  {health?.connected
                    ? `Connected to FastAPI Backend (${health.baseUrl})`
                    : "Standalone Simulated Mode (Backend Offline or Unconfigured)"}
                </div>
                <div className="mt-0.5 font-mono text-xs text-slate-400">
                  {health?.connected
                    ? `GET /healthz -> OK · Core v${health.version} · API ${health.apiVersion}${health.errorDetail ? ` · ${health.errorDetail}` : ""}`
                    : health?.errorDetail ??
                      "No backend is configured for this deployment (VEXREACH_API_BASE_URL is unset). The interactive demos on this page run on a bundled, clearly labelled simulated corpus."}
                </div>
                {health?.connected && readiness && (
                  <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10px] uppercase tracking-wider">
                    <span
                      className={`border px-2 py-0.5 ${
                        readiness.status === "ready"
                          ? "border-signal-emerald/45 text-emerald-300"
                          : "border-signal-amber/45 text-amber-200"
                      }`}
                    >
                      /readyz: {readiness.status}
                    </span>
                    {Object.entries(readiness.checks).map(([name, ok]) => (
                      <span
                        key={name}
                        className={`border px-2 py-0.5 ${
                          ok
                            ? "border-slate-700 text-slate-300"
                            : "border-signal-amber/45 text-amber-200"
                        }`}
                      >
                        {name}: {ok ? "ok" : "failing"}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <span
              className={`border px-3 py-1 font-mono text-[10px] uppercase tracking-wider ${
                health?.connected
                  ? "border-signal-emerald/45 bg-signal-emerald/10 text-emerald-300"
                  : "border-signal-amber/40 bg-signal-amber/10 text-amber-200"
              }`}
            >
              {health?.connected ? "LIVE FASTAPI TELEMETRY" : "STANDALONE DEMO FALLBACK"}
            </span>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Registered Integrations from /api/v1/integrations */}
            <div className="lg:col-span-6">
              <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-signal-blue">
                <Server className="h-3.5 w-3.5" />
                <span>
                  Backend Adapter Registry ({health?.connected ? "Live /api/v1/integrations" : "Simulated Snapshot"})
                </span>
              </div>
              <div className="mt-3 space-y-2.5">
                {integrations.slice(0, 5).map((item) => (
                  <div
                    key={item.integration_id}
                    className="border border-slate-800 bg-navy-950/75 p-3 font-mono text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-signal-ice font-semibold">{item.name}</span>
                      <span
                        className={
                          item.configured ? "text-emerald-300" : "text-amber-300"
                        }
                      >
                        {item.configured ? "CONFIGURED" : "NOT CONFIGURED ON HOST"}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">{item.permission_boundary}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Live Persisted Assessments & Findings from SQLite / EvidenceStore */}
            <div className="lg:col-span-6">
              <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-signal-blue">
                <Activity className="h-3.5 w-3.5" />
                <span>
                  {health?.connected
                    ? `Persisted Assessments (${assessments.length})`
                    : "Non-Conflated API Schema Contract"}
                </span>
              </div>

              {health?.connected ? (
                <div className="mt-3 space-y-3">
                  {assessments.length === 0 ? (
                    <div className="border border-slate-800 bg-navy-950/75 p-4 font-mono text-xs text-slate-300">
                      Backend `/api/v1/assessments` responded cleanly with `0` persisted scans. Run a CLI scan or `POST /api/v1/assessments` to populate evidence records.
                    </div>
                  ) : (
                    <>
                      {assessments.slice(0, 2).map((a) => (
                        <div
                          key={a.assessment_id}
                          className="border border-slate-800 bg-navy-950/80 p-3 font-mono text-xs"
                        >
                          <div className="flex items-center justify-between text-signal-blue">
                            <span>{a.assessment_id}</span>
                            <span>{a.scan_status}</span>
                          </div>
                          <div className="mt-1 text-slate-300 truncate">{a.target_path}</div>
                          <div className="mt-1.5 text-[11px] text-slate-400">
                            Packages: {a.packages_count} · Findings: {a.vulnerabilities_count} · Reachability:{" "}
                            {a.has_reachability ? "yes" : "no"} · OpenVEX: {a.has_openvex ? "yes" : "no"}
                          </div>
                        </div>
                      ))}

                      {findings.length > 0 && (
                        <div className="border border-slate-800 bg-navy-950 p-3 font-mono text-[11px]">
                          <div className="mb-2 uppercase text-slate-400">
                            Sample Live Findings (`/vulnerabilities`)
                          </div>
                          {findings.slice(0, 3).map((f) => (
                            <div
                              key={`${f.vulnerability_id}-${f.package_name}`}
                              className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 py-1.5"
                            >
                              <span className="text-signal-ice">
                                {f.vulnerability_id} ({f.package_name})
                              </span>
                              <span className="text-signal-blue">
                                path={String(f.static_path_identified)} · exploit={String(f.exploitability_established)} · vex={f.openvex_status ?? "none"}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                      {policy && (
                        <div className="border border-slate-800 bg-navy-950 p-3 font-mono text-[11px]">
                          <div className="mb-2 uppercase text-slate-400">
                            OpenVEX policy evaluation (`/policy-evaluation`) · {policy.assessment_id}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {Object.entries(policy.status_counts).map(([status, count]) => (
                              <span
                                key={status}
                                className="border border-slate-700 px-2 py-0.5 text-signal-ice"
                              >
                                {status}: {count}
                              </span>
                            ))}
                            {Object.keys(policy.status_counts).length === 0 && (
                              <span className="text-slate-400">no statements emitted</span>
                            )}
                          </div>
                          <div className="mt-2 text-slate-400">
                            decisions: {policy.decisions_count} · warnings: {policy.warnings_count} · OpenVEX schema valid:{" "}
                            {policy.schema_valid ? "yes" : "no"}
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              ) : (
                <div className="mt-3 border border-slate-800 bg-navy-950/75 p-4 font-mono text-xs text-slate-300 leading-relaxed">
                  <p>
                    When a backend is connected, this panel reads real <code>/healthz</code>, <code>/readyz</code>, <code>/api/v1/integrations</code>, <code>/api/v1/assessments</code> and the latest assessment&apos;s <code>/vulnerabilities</code> and <code>/policy-evaluation</code> records through a read-only, allow-listed proxy. Until then the registry on the left is a labelled simulated snapshot.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
