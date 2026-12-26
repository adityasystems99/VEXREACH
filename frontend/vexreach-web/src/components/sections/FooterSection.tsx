import { ArrowRight, BookOpen, GitBranch, Terminal } from "lucide-react";
import Link from "next/link";
import { SITE_CONFIG } from "@/config/site";

export function FooterSection() {
  const contributeHref = SITE_CONFIG.contributeUrl || "/docs#contributing";
  const contributeIsExternal = Boolean(SITE_CONFIG.contributeUrl);

  return (
    <>
      <section
        aria-label="Final Call to Action"
        className="border-b border-slate-800/80 bg-navy-950/60 py-16"
      >
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="border border-slate-800 bg-graphite p-8 sm:p-10">
            <div className="flex flex-col justify-between gap-8 lg:flex-row lg:items-center">
              <div className="max-w-xl">
                <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
                  Understand the path. Prove the risk.
                </div>
                <h2 className="mt-3 font-serif text-3xl sm:text-4xl text-signal-ice">
                  Built for engineers who demand verifiable security evidence.
                </h2>
                <p className="mt-3 text-sm leading-relaxed text-slate-300">
                  Read integration documentation, connect local REST/OpenVEX workflows, or contribute to Python and Go static reachability engines.
                </p>
              </div>

              <div className="flex flex-wrap gap-3">
                {SITE_CONFIG.docsIsExternal ? (
                  <a
                    href={SITE_CONFIG.docsUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-2 border border-signal-blue bg-signal-blue/15 px-5 py-3 font-mono text-xs uppercase tracking-wider text-signal-ice transition hover:bg-signal-blue/25"
                  >
                    <BookOpen className="h-4 w-4" />
                    <span>Read Documentation</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </a>
                ) : (
                  <Link
                    href={SITE_CONFIG.docsUrl}
                    className="inline-flex items-center gap-2 border border-signal-blue bg-signal-blue/15 px-5 py-3 font-mono text-xs uppercase tracking-wider text-signal-ice transition hover:bg-signal-blue/25"
                  >
                    <BookOpen className="h-4 w-4" />
                    <span>Read Documentation</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                )}

                {SITE_CONFIG.githubUrl && (
                  <a
                    href={SITE_CONFIG.githubUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-2 border border-slate-700 bg-navy-950 px-5 py-3 font-mono text-xs uppercase tracking-wider text-slate-200 transition hover:border-signal-blue"
                  >
                    <GitBranch className="h-4 w-4" />
                    <span>GitHub Repository</span>
                  </a>
                )}

                {contributeIsExternal ? (
                  <a
                    href={contributeHref}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-2 border border-slate-700 bg-navy-950 px-5 py-3 font-mono text-xs uppercase tracking-wider text-slate-200 transition hover:border-signal-blue"
                  >
                    <GitBranch className="h-4 w-4" />
                    <span>Contribute</span>
                  </a>
                ) : (
                  <Link
                    href={contributeHref}
                    className="inline-flex items-center gap-2 border border-slate-700 bg-navy-950 px-5 py-3 font-mono text-xs uppercase tracking-wider text-slate-200 transition hover:border-signal-blue"
                  >
                    <GitBranch className="h-4 w-4" />
                    <span>Contribute</span>
                  </Link>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      <footer className="bg-graphite py-8">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 font-mono text-[11px] text-slate-400 sm:px-6 lg:px-8">
          <div className="flex items-center gap-2">
            <Terminal className="h-3.5 w-3.5 text-signal-blue" />
            <span>VEXReach Vulnerability Intelligence Platform · Apache-2.0</span>
          </div>
          <div>
            Configurable URLs via NEXT_PUBLIC_VEXREACH_* · Reachability != Exploitability
          </div>
        </div>
      </footer>
    </>
  );
}
