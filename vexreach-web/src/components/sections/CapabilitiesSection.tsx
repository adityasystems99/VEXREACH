import { Shield } from "lucide-react";
import { ENGINE_CAPABILITIES } from "@/config/capabilities";

export function CapabilitiesSection() {
  return (
    <section
      id="capabilities"
      aria-label="VEXReach Core Engines"
      className="border-b border-slate-800/80 bg-graphite py-20"
    >
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="max-w-3xl">
          <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
            Modular Monolith Core // 8 Engines
          </div>
          <h2 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-signal-ice">
            Evidence-backed security intelligence at every boundary.
          </h2>
          <p className="mt-4 text-sm sm:text-base font-light leading-relaxed text-slate-300">
            Each engine produces strictly typed Pydantic domain outputs, preserves raw provenance with SHA-256 digests, and separates dependency discovery from exploitability conclusions.
          </p>
        </div>

        <div className="mt-12 grid grid-cols-1 gap-4 md:grid-cols-2">
          {ENGINE_CAPABILITIES.map((cap) => (
            <article
              key={cap.id}
              className="flex flex-col justify-between border border-slate-800 bg-navy-950/70 p-6 transition hover:border-signal-blue/45"
            >
              <div>
                <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                  <span className="text-signal-blue">ENGINE {cap.number}</span>
                  <span
                    className={`inline-flex items-center gap-1 border px-2 py-0.5 text-[10px] uppercase ${cap.maturity === "implemented_verified"
                        ? "border-signal-blue/45 bg-signal-blue/10 text-signal-ice"
                        : "border-slate-700 bg-graphite text-slate-300"
                      }`}
                  >
                    <Shield className="h-3 w-3 text-signal-blue" />
                    {cap.maturity === "implemented_verified"
                      ? "Implemented Core"
                      : "Core · External Collector/Runner"}
                  </span>
                </div>

                <h3 className="mt-3 font-serif text-2xl text-signal-ice">{cap.title}</h3>
                <div className="mt-1 font-mono text-xs text-slate-400">{cap.subtitle}</div>
                <p className="mt-3 text-sm leading-relaxed text-slate-300">{cap.summary}</p>
              </div>

              <div className="mt-5 space-y-2.5 border-t border-slate-800/80 pt-4">
                <div className="flex flex-wrap gap-1.5">
                  {cap.artifacts.map((art) => (
                    <span
                      key={art}
                      className="border border-slate-800 bg-graphite px-2 py-0.5 font-mono text-[10px] text-slate-300"
                    >
                      {art}
                    </span>
                  ))}
                </div>
                <p className="font-mono text-[11px] text-amber-200/80">{cap.boundaryNote}</p>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
