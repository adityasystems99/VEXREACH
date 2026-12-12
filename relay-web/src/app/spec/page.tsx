import { ArrowLeft, FileCode2 } from "lucide-react";
import Link from "next/link";
import { ParticleField } from "@/components/motion/ParticleField";
import { SignatureS } from "@/components/typography/SignatureS";
import { Navigation } from "@/components/ui/Navigation";
import { PROTOCOL_ENV } from "@/config/protocol";
import { DRAFT_SPEC_PARAMETERS } from "@/lib/protocol-api";

export default function SpecPage() {
  return (
    <div className="relative min-h-screen bg-obsidian text-ivory">
      <Navigation />
      <ParticleField />

      <main className="relative z-10 mx-auto max-w-4xl px-6 pb-24 pt-28">
        <Link
          href="/"
          className="inline-flex items-center gap-2 text-xs uppercase tracking-[0.2em] text-ambercore-300/85 hover:text-ambercore-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Six-Scene Experience
        </Link>

        <header className="mt-8 border-b border-white/10 pb-8">
          <div className="flex items-center gap-2.5 text-[11px] uppercase tracking-[0.26em] text-ambercore-300/80">
            <SignatureS variant="mark" className="h-5 w-4" />
            <span>Configurable Architecture Draft</span>
          </div>
          <h1 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-ivory">
            Protocol Specification Parameters
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-300/85">
            {PROTOCOL_ENV.lastUpdatedNote} Specific cryptographic proofs, ciphers, and formal security claims are intentionally left configurable until verified by the canonical protocol document.
          </p>
        </header>

        <section aria-label="Configurable Spec Parameters" className="mt-10 space-y-4">
          {DRAFT_SPEC_PARAMETERS.map((param) => (
            <article
              key={param.key}
              className="border border-white/15 bg-midnight-950/70 p-6 transition hover:border-ambercore-300/40"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <FileCode2 className="h-4 w-4 text-ambercore-300" />
                  <span className="font-mono text-xs text-ambercore-200">{param.key}</span>
                </div>
                <span className="text-[10px] uppercase tracking-[0.22em] text-slate-400">
                  {param.category}
                </span>
              </div>
              <h2 className="mt-3 font-serif text-2xl text-ivory">{param.configuredValue}</h2>
              <p className="mt-2 text-xs leading-relaxed text-slate-300/80">{param.rationale}</p>
            </article>
          ))}
        </section>
      </main>
    </div>
  );
}
