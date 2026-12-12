"use client";

import { ArrowLeft, CheckCircle2, Network } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { ParticleField } from "@/components/motion/ParticleField";
import { SignatureS } from "@/components/typography/SignatureS";
import { Navigation } from "@/components/ui/Navigation";
import { PROTOCOL_ENV } from "@/config/protocol";
import { RELAY_ROLES } from "@/lib/protocol-api";

export default function RelayOperatorPage() {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const currentRole = RELAY_ROLES[selectedIdx];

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
            <span>Relay Participation</span>
          </div>
          <h1 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-ivory">
            Be someone else’s first hop
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-300/85">
            Select a relay participation role below to review draft operational boundaries. Node binary installation commands are withheld until official protocol release artifacts are published.
          </p>
        </header>

        <div className="mt-8 grid grid-cols-1 gap-3 sm:grid-cols-3">
          {RELAY_ROLES.map((role, idx) => (
            <button
              key={role.roleName}
              type="button"
              onClick={() => setSelectedIdx(idx)}
              className={`border px-4 py-3 text-left transition ${
                selectedIdx === idx
                  ? "border-ambercore-300/70 bg-midnight-900/90 text-ambercore-200"
                  : "border-white/15 bg-obsidian/60 text-slate-300 hover:border-white/30"
              }`}
            >
              <Network className="mb-2 h-4 w-4 text-ambercore-300" />
              <div className="font-serif text-lg">{role.roleName}</div>
            </button>
          ))}
        </div>

        <section className="mt-6 border border-white/15 bg-midnight-950/75 p-6 sm:p-8">
          <h2 className="font-serif text-2xl text-ivory">{currentRole.roleName}</h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">
            {currentRole.responsibility}
          </p>

          <h3 className="mt-6 text-[11px] uppercase tracking-[0.22em] text-ambercore-300/85">
            Draft Operational Expectations
          </h3>
          <ul className="mt-3 space-y-2.5">
            {currentRole.minimumRequirements.map((req) => (
              <li key={req} className="flex items-start gap-2.5 text-sm text-ivory/90">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-ambercore-300/80" />
                <span>{req}</span>
              </li>
            ))}
          </ul>

          <div className="mt-6 border-t border-white/10 pt-4 text-xs text-slate-400">
            <strong>Trust Boundary:</strong> {currentRole.trustBoundaryNote}
          </div>
          <div className="mt-2 text-[11px] text-ambercore-300/75">
            Mode: {PROTOCOL_ENV.isMockMode ? "Standalone Demo (No Backend Required)" : "Connected"}
          </div>
        </section>
      </main>
    </div>
  );
}
