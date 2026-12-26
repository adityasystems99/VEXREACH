"use client";

import { ArrowUpRight, Compass, FileText, Network, Users, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { SignatureS } from "@/components/typography/SignatureS";
import { FINAL_ACTIONS, SCENE_COPY } from "@/config/copy";
import { PROTOCOL_ENV } from "@/config/protocol";

interface FinalInvitationProps {
  visible?: boolean;
}

const ACTION_ICONS: Record<string, React.ReactNode> = {
  "explore-protocol": <Compass className="h-4 w-4 text-ambercore-300" />,
  "read-spec": <FileText className="h-4 w-4 text-ambercore-300" />,
  "become-relay": <Network className="h-4 w-4 text-ambercore-300" />,
  "join-project": <Users className="h-4 w-4 text-ambercore-300" />,
};

/**
 * Scene 6 — Quiet final invitation to participate as someone else's first hop,
 * backed exclusively by active destinations and an interactive Join Project drawer.
 */
export function FinalInvitation({ visible = true }: FinalInvitationProps) {
  const [joinOpen, setJoinOpen] = useState(false);
  const [submittedEmail, setSubmittedEmail] = useState("");
  const [roleInterest, setRoleInterest] = useState("first-hop-operator");
  const [registeredLocally, setRegisteredLocally] = useState(false);

  const copy = SCENE_COPY["first-hop"];

  const handleJoinSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!submittedEmail.trim()) return;
    setRegisteredLocally(true);
  };

  return (
    <div
      className={`mx-auto flex w-full max-w-3xl flex-col items-center text-center transition-opacity duration-500 ${
        visible ? "pointer-events-auto opacity-100" : "pointer-events-none opacity-0"
      }`}
    >
      <p className="mb-3 flex items-center gap-2.5 text-[11px] font-medium uppercase tracking-[0.28em] text-ambercore-300/85">
        <span className="inline-block h-[1px] w-5 bg-ambercore-400/55" />
        <span>{copy.eyebrow}</span>
        <span className="inline-block h-[1px] w-5 bg-ambercore-400/55" />
      </p>

      <h2 className="font-serif text-4xl sm:text-6xl font-normal leading-[1.04] tracking-[-0.015em] text-ivory">
        <span className="whitespace-nowrap">
          <span className="sr-only">S</span>
          <SignatureS variant="drop" />
          <span>omeone</span>
        </span>
        {" is waiting beyond the field."}
      </h2>

      <p className="mt-4 font-serif text-xl sm:text-2xl italic text-ambercore-200/95">
        {copy.secondaryLine}
      </p>

      <p className="mt-3 max-w-xl text-xs sm:text-sm font-light leading-relaxed text-slate-300/80">
        {copy.technicalNote}
      </p>

      {/* Subtle architectural action grid — zero chunky SaaS cards, hairline luminance borders only */}
      <div className="mt-8 grid w-full grid-cols-1 gap-3 sm:grid-cols-2">
        {FINAL_ACTIONS.filter((a) => a.active).map((action) => {
          const inner = (
            <div className="flex h-full items-center justify-between gap-4 border border-white/15 bg-obsidian/70 px-5 py-4 text-left backdrop-blur-md transition duration-300 group-hover:border-ambercore-300/55 group-hover:bg-midnight-900/75">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 shrink-0">{ACTION_ICONS[action.id]}</span>
                <div>
                  <div className="font-serif text-lg tracking-wide text-ivory group-hover:text-ambercore-200">
                    {action.label}
                  </div>
                  <p className="mt-0.5 text-[11px] leading-snug text-slate-400">
                    {action.detail}
                  </p>
                </div>
              </div>
              <ArrowUpRight className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-ambercore-300" />
            </div>
          );

          if (action.actionType === "route" && action.href) {
            return (
              <Link key={action.id} href={action.href} className="group block">
                {inner}
              </Link>
            );
          }

          return (
            <button
              key={action.id}
              type="button"
              onClick={() => {
                setRegisteredLocally(false);
                setJoinOpen(true);
              }}
              className="group block w-full text-left"
            >
              {inner}
            </button>
          );
        })}
      </div>

      {/* Interactive Join Project modal drawer */}
      {joinOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Join the Private Relay Project"
          className="fixed inset-0 z-50 flex items-center justify-center bg-obsidian/85 p-4 backdrop-blur-lg"
        >
          <div className="relative w-full max-w-md border border-ambercore-300/30 bg-midnight-950 p-6 sm:p-8 text-left shadow-2xl">
            <button
              type="button"
              onClick={() => setJoinOpen(false)}
              aria-label="Close project participation panel"
              className="absolute right-4 top-4 p-1.5 text-slate-400 transition hover:text-ivory"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="flex items-center gap-2.5">
              <SignatureS variant="mark" className="h-6 w-5" />
              <span className="text-[11px] uppercase tracking-[0.26em] text-ambercore-300/80">
                Project Participation
              </span>
            </div>

            <h3 className="mt-3 font-serif text-2xl text-ivory">
              Contribute or prepare a relay
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-300/80">
              {PROTOCOL_ENV.isMockMode
                ? "Standalone frontend demo mode: submissions remain in local browser session state until a live registration API is attached via NEXT_PUBLIC_RELAY_API_BASE_URL."
                : "Connected to configured relay backend registry."}
            </p>

            {registeredLocally ? (
              <div className="mt-6 border border-ambercore-300/35 bg-ambercore-500/10 p-4 text-xs text-ambercore-200">
                Recorded local interest for <strong>{submittedEmail}</strong> ({roleInterest}). No remote network transmission was performed in standalone demo mode.
              </div>
            ) : (
              <form onSubmit={handleJoinSubmit} className="mt-5 space-y-4">
                <div>
                  <label
                    htmlFor="join-email"
                    className="block text-[11px] uppercase tracking-[0.2em] text-slate-400"
                  >
                    Contact or Handle
                  </label>
                  <input
                    id="join-email"
                    type="text"
                    required
                    value={submittedEmail}
                    onChange={(e) => setSubmittedEmail(e.target.value)}
                    placeholder="you@example.org or @handle"
                    className="mt-1.5 w-full border border-white/15 bg-obsidian px-3.5 py-2.5 text-sm text-ivory placeholder:text-slate-500 focus:border-ambercore-300/60 focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="join-role"
                    className="block text-[11px] uppercase tracking-[0.2em] text-slate-400"
                  >
                    Participation Focus
                  </label>
                  <select
                    id="join-role"
                    value={roleInterest}
                    onChange={(e) => setRoleInterest(e.target.value)}
                    className="mt-1.5 w-full border border-white/15 bg-obsidian px-3.5 py-2.5 text-sm text-ivory focus:border-ambercore-300/60 focus:outline-none"
                  >
                    <option value="first-hop-operator">First-Hop Relay Operator</option>
                    <option value="spec-review">Protocol & Cryptography Reviewer</option>
                    <option value="client-sdk">Client & Transport Contributor</option>
                  </select>
                </div>

                <button
                  type="submit"
                  className="w-full border border-ambercore-300/60 bg-ambercore-500/15 py-2.5 text-xs uppercase tracking-[0.22em] text-ambercore-200 transition hover:bg-ambercore-500/25"
                >
                  Save Local Intent
                </button>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
