import { ArrowLeft, BookOpen, GitBranch, Terminal } from "lucide-react";
import Link from "next/link";
import { Navbar } from "@/components/ui/Navbar";

const API_ENDPOINTS: readonly { method: "GET" | "POST"; path: string; role: string; note: string }[] = [
  { method: "GET", path: "/healthz", role: "public", note: "Liveness, dependency-free" },
  { method: "GET", path: "/readyz", role: "public", note: "Readiness: SQLite, evidence dir, auth config (503 when degraded)" },
  { method: "POST", path: "/api/v1/assessments", role: "operator", note: "Start an assessment job" },
  { method: "GET", path: "/api/v1/jobs/{job_id}", role: "viewer", note: "Job status" },
  { method: "GET", path: "/api/v1/assessments", role: "viewer", note: "Paginated assessments" },
  { method: "GET", path: "/api/v1/assessments/{id}", role: "viewer", note: "One assessment" },
  { method: "GET", path: "/api/v1/assessments/{id}/vulnerabilities", role: "viewer", note: "Findings with non-conflated evidence fields" },
  { method: "GET", path: "/api/v1/assessments/{id}/dependencies", role: "viewer", note: "SBOM packages" },
  { method: "GET", path: "/api/v1/assessments/{id}/reachability", role: "viewer", note: "Static reachability report" },
  { method: "GET", path: "/api/v1/assessments/{id}/attack-paths", role: "viewer", note: "Exposure surfaces and taint" },
  { method: "GET", path: "/api/v1/assessments/{id}/risk", role: "viewer", note: "Explainable priority scoring" },
  { method: "GET", path: "/api/v1/assessments/{id}/runtime-observations", role: "viewer", note: "Runtime evidence" },
  { method: "POST", path: "/api/v1/assessments/{id}/runtime-observations", role: "operator", note: "Ingest runtime observations" },
  { method: "POST", path: "/api/v1/assessments/{id}/simulate", role: "operator", note: "What-if upgrade simulation" },
  { method: "GET", path: "/api/v1/assessments/{id}/evidence", role: "viewer", note: "Evidence artifact index" },
  { method: "GET", path: "/api/v1/assessments/{id}/openvex", role: "viewer", note: "OpenVEX 0.2.0 document" },
  { method: "GET", path: "/api/v1/assessments/{id}/policy-evaluation", role: "viewer", note: "Deterministic policy decisions" },
  { method: "GET", path: "/api/v1/assessments/{id}/history", role: "viewer", note: "Monotonic OpenVEX revisions" },
  { method: "POST", path: "/api/v1/assessments/{id}/reassess-plan", role: "operator", note: "Selective engine invalidation plan" },
  { method: "GET", path: "/api/v1/integrations", role: "viewer", note: "Registered adapters and permission boundaries" },
  { method: "POST", path: "/api/v1/webhooks/ci", role: "operator", note: "CI drift webhook" },
  { method: "GET", path: "/api/v1/audit-logs", role: "admin", note: "Audit trail" },
];

export default function VEXReachDocsPage() {
  return (
    <div className="min-h-screen bg-graphite text-signal-ice">
      <Navbar />
      <main className="mx-auto max-w-4xl px-4 pb-24 pt-12 sm:px-6 lg:px-8">
        <Link
          href="/"
          className="inline-flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-signal-blue hover:text-signal-ice"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to VEXReach Experience
        </Link>

        <header className="mt-8 border-b border-slate-800 pb-8">
          <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
            <BookOpen className="h-4 w-4" />
            <span>Documentation &amp; Integration Guide</span>
          </div>
          <h1 className="mt-3 font-serif text-4xl sm:text-5xl text-signal-ice">
            VEXReach Technical Reference
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-300">
            Configure repository URLs, CLI workflows, REST API integration, and security boundaries cleanly without assuming external cluster access.
          </p>
        </header>

        <section className="mt-10 space-y-6">
          <article className="border border-slate-800 bg-navy-950/75 p-6">
            <div className="flex items-center gap-2 font-mono text-xs text-signal-blue">
              <Terminal className="h-4 w-4" />
              <span>1. Backend REST API Integration</span>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              This site never calls the API from the browser. A same-origin, read-only proxy at{" "}
              <code className="font-mono text-xs text-signal-blue">/api/vexreach</code> forwards an allow-list of GET
              requests (<code className="font-mono text-xs">/healthz</code>, <code className="font-mono text-xs">/readyz</code>,{" "}
              <code className="font-mono text-xs">/api/v1/integrations</code>, <code className="font-mono text-xs">/api/v1/assessments</code>,
              and the latest assessment&apos;s <code className="font-mono text-xs">/vulnerabilities</code> and{" "}
              <code className="font-mono text-xs">/policy-evaluation</code>). Configure it with server-side variables only:
            </p>
            <pre className="mt-4 overflow-x-auto border border-slate-800 bg-graphite p-4 font-mono text-xs text-slate-200">
{`VEXREACH_API_BASE_URL=https://<your-api-host>   # server-side only
VEXREACH_API_TOKEN=<viewer-role token>          # server-side only, never NEXT_PUBLIC_*

# Local development
python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000
cd frontend/vexreach-web && npm run dev`}
            </pre>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              With <code className="font-mono text-xs">VEXREACH_API_BASE_URL</code> unset the page runs in standalone
              mode and says so. The API itself is a container (<code className="font-mono text-xs">Dockerfile.api</code>)
              that needs a persistent volume for SQLite and evidence; it is not a static site.
            </p>
          </article>

          <article className="border border-slate-800 bg-navy-950/75 p-6">
            <div className="font-mono text-xs text-signal-blue">API endpoint reference (v1)</div>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              With auth enabled, every <code className="font-mono text-xs">/api/v1</code> call needs a Bearer token whose
              role is at least the one shown (viewer &lt; operator &lt; admin). Interactive OpenAPI docs are served by the
              backend at <code className="font-mono text-xs">/api/v1/docs</code>.
            </p>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full border-collapse text-left font-mono text-[11px]">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3 font-normal">Method</th>
                    <th className="py-2 pr-3 font-normal">Path</th>
                    <th className="py-2 pr-3 font-normal">Role</th>
                    <th className="py-2 font-normal">Purpose</th>
                  </tr>
                </thead>
                <tbody>
                  {API_ENDPOINTS.map((e) => (
                    <tr key={`${e.method} ${e.path}`} className="border-b border-slate-800/70 align-top">
                      <td className="py-1.5 pr-3 text-signal-blue">{e.method}</td>
                      <td className="py-1.5 pr-3 text-signal-ice">{e.path}</td>
                      <td className="py-1.5 pr-3 text-slate-300">{e.role}</td>
                      <td className="py-1.5 text-slate-400">{e.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </article>

          <article className="border border-slate-800 bg-navy-950/75 p-6">
            <div className="font-mono text-xs text-signal-blue">
              2. Non-Conflated Security Principles
            </div>
            <ul className="mt-3 space-y-2 text-sm text-slate-300">
              <li>• Package presence in an SBOM never implies runtime execution reachability.</li>
              <li>• Static call-graph paths identify candidate exposure, never guaranteed practical exploitability.</li>
              <li>• Absence of runtime observations never triggers `not_affected` OpenVEX verdicts.</li>
              <li>• LLM outputs are quarantined candidate proposals validated deterministically against dependency ASTs.</li>
            </ul>
          </article>

          <article id="contributing" className="border border-slate-800 bg-navy-950/75 p-6">
            <div className="flex items-center gap-2 font-mono text-xs text-signal-blue">
              <GitBranch className="h-4 w-4" />
              <span>3. Contributing &amp; External URL Configuration</span>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              Repository, contribution guide, and external documentation links are build-time values (they are baked into the page, so redeploy after changing them), driven by{" "}
              <code className="font-mono text-xs text-signal-ice">
                NEXT_PUBLIC_VEXREACH_GITHUB_URL
              </code>
              ,{" "}
              <code className="font-mono text-xs text-signal-ice">
                NEXT_PUBLIC_VEXREACH_CONTRIBUTE_URL
              </code>
              , and{" "}
              <code className="font-mono text-xs text-signal-ice">
                NEXT_PUBLIC_VEXREACH_DOCS_URL
              </code>{" "}
              in <code className="font-mono text-xs">frontend/vexreach-web/.env.example</code>. See repository <code className="font-mono text-xs">CONTRIBUTING.md</code> and <code className="font-mono text-xs">docs/api/API_GUIDE.md</code>.
            </p>
          </article>
        </section>
      </main>
    </div>
  );
}
