import { ArrowLeft, BookOpen, GitBranch, Terminal } from "lucide-react";
import Link from "next/link";
import { Navbar } from "@/components/ui/Navbar";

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
              Launch VEXReach&apos;s modular backend server and point{" "}
              <code className="font-mono text-xs text-signal-blue">
                NEXT_PUBLIC_VEXREACH_API_BASE_URL
              </code>{" "}
              at your FastAPI host (defaults to{" "}
              <code className="font-mono text-xs text-signal-ice">
                http://127.0.0.1:8000
              </code>{" "}
              in local development):
            </p>
            <pre className="mt-4 overflow-x-auto border border-slate-800 bg-graphite p-4 font-mono text-xs text-slate-200">
{`# Terminal 1 — Start VEXReach FastAPI Backend
.\\.venv\\Scripts\\python.exe -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Start VEXReach Web Frontend
cd frontend/vexreach-web
npm run dev`}
            </pre>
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
              Repository, contribution guide, and external documentation links are driven strictly by{" "}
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
