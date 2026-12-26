"use client";

import { ArrowLeft, EyeOff, Layers, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ParticleField } from "@/components/motion/ParticleField";
import { SignatureS } from "@/components/typography/SignatureS";
import { Navigation } from "@/components/ui/Navigation";
import { PROTOCOL_ENV } from "@/config/protocol";
import {
  fetchNetworkHealth,
  fetchProtocolStatistics,
  type NetworkHealthStatus,
  type ProtocolStatistics,
} from "@/lib/protocol-api";

export default function ProtocolPage() {
  const [stats, setStats] = useState<ProtocolStatistics | null>(null);
  const [health, setHealth] = useState<NetworkHealthStatus | null>(null);
  const [selectedHop, setSelectedHop] = useState<"origin" | "hop1" | "hop2" | "egress">("hop1");

  useEffect(() => {
    void fetchProtocolStatistics().then(setStats);
    void fetchNetworkHealth().then(setHealth);
  }, []);

  const hopPerspective: Record<
    "origin" | "hop1" | "hop2" | "egress",
    { title: string; knows: string; blindTo: string }
  > = {
    origin: {
      title: "Initiating Endpoint",
      knows: "Final intended destination & local payload before outer wrapping.",
      blindTo: "Passive network observers between non-adjacent relay boundaries.",
    },
    hop1: {
      title: "First Hop (Ingress Peer)",
      knows: "Upstream client socket address and the immediate next relay hop.",
      blindTo: "Inner destination address and application payload contents.",
    },
    hop2: {
      title: "Intermediate Transit Hop",
      knows: "Preceding relay peer and succeeding forwarding target only.",
      blindTo: "Original client IP identity as well as final egress endpoint.",
    },
    egress: {
      title: "Egress / Exit Gate",
      knows: "Immediate upstream transit hop and ultimate target address.",
      blindTo: "Who originated the relay chain across prior hops.",
    },
  };

  return (
    <div className="relative min-h-screen bg-obsidian text-ivory">
      <Navigation />
      <ParticleField />

      <main className="relative z-10 mx-auto max-w-5xl px-6 pb-24 pt-28">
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
            <span>Separation Architecture</span>
          </div>
          <h1 className="mt-3 font-serif text-4xl sm:text-5xl font-normal text-ivory">
            How origin decouples from observation
          </h1>
          <p className="mt-4 max-w-2xl text-sm leading-relaxed text-slate-300/85">
            {PROTOCOL_ENV.lastUpdatedNote}
          </p>
        </header>

        {/* Interactive Hop Blindness Explorer */}
        <section aria-label="Interactive Hop Separation Diagram" className="mt-12">
          <div className="flex items-center justify-between gap-4">
            <h2 className="font-serif text-2xl text-ivory">Inspect Perspective per Hop</h2>
            <span className="border border-ambercore-400/30 bg-ambercore-500/10 px-3 py-1 text-[10px] uppercase tracking-[0.22em] text-ambercore-200">
              {stats?.source === "live_api" ? "Live Telemetry" : "Configurable Draft Model"}
            </span>
          </div>

          <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(["origin", "hop1", "hop2", "egress"] as const).map((key, idx) => (
              <button
                key={key}
                type="button"
                onClick={() => setSelectedHop(key)}
                className={`border px-4 py-3 text-left transition ${
                  selectedHop === key
                    ? "border-ambercore-300/70 bg-midnight-900/90 text-ambercore-200"
                    : "border-white/15 bg-obsidian/60 text-slate-300 hover:border-white/35"
                }`}
              >
                <div className="text-[10px] uppercase tracking-[0.2em] text-slate-400">
                  Stage 0{idx + 1}
                </div>
                <div className="mt-1 font-serif text-lg">{hopPerspective[key].title}</div>
              </button>
            ))}
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 border border-white/15 bg-midnight-950/75 p-6 sm:grid-cols-2">
            <div>
              <div className="flex items-center gap-2 text-xs uppercase tracking-[0.2em] text-slate-300">
                <Layers className="h-4 w-4 text-ambercore-300" />
                <span>Visible Context</span>
              </div>
              <p className="mt-2.5 text-sm leading-relaxed text-ivory/90">
                {hopPerspective[selectedHop].knows}
              </p>
            </div>
            <div>
              <div className="flex items-center gap-2 text-xs uppercase tracking-[0.2em] text-slate-300">
                <EyeOff className="h-4 w-4 text-ambercore-300" />
                <span>Separated / Blind To</span>
              </div>
              <p className="mt-2.5 text-sm leading-relaxed text-ivory/90">
                {hopPerspective[selectedHop].blindTo}
              </p>
            </div>
          </div>
        </section>

        {/* Separated Adapter Telemetry */}
        <section aria-label="Adapter Status" className="mt-12 border-t border-white/10 pt-10">
          <div className="flex items-start gap-3 border border-white/10 bg-midnight-950/50 p-4 text-xs text-slate-300/85">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-ambercore-300" />
            <p>
              <strong>Backend Readiness Adapter:</strong>{" "}
              {stats?.sourceNote ?? "Loading adapter configuration..."}{" "}
              {health && `(Health state: ${health.state})`}
            </p>
          </div>

          {stats && (
            <dl className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="border border-white/10 p-4">
                <dt className="text-[10px] uppercase tracking-[0.22em] text-slate-400">
                  Topology Sample
                </dt>
                <dd className="mt-2 font-serif text-xl text-ivory">{stats.sampleNodesObserved}</dd>
              </div>
              <div className="border border-white/10 p-4">
                <dt className="text-[10px] uppercase tracking-[0.22em] text-slate-400">
                  Forwarding Path
                </dt>
                <dd className="mt-2 font-serif text-xl text-ivory">{stats.configuredHopModel}</dd>
              </div>
              <div className="border border-white/10 p-4">
                <dt className="text-[10px] uppercase tracking-[0.22em] text-slate-400">
                  Latency Target
                </dt>
                <dd className="mt-2 font-serif text-xl text-ivory">
                  {stats.medianRelayOverheadLabel}
                </dd>
              </div>
              <div className="border border-white/10 p-4">
                <dt className="text-[10px] uppercase tracking-[0.22em] text-slate-400">
                  Distribution
                </dt>
                <dd className="mt-2 font-serif text-xl text-ivory">{stats.regionsRepresented}</dd>
              </div>
            </dl>
          )}
        </section>
      </main>
    </div>
  );
}
