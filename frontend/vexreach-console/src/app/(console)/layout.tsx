import Link from "next/link";
import type { ReactNode } from "react";
import { Spotlight } from "@/components/Spotlight";
import { authMode } from "@/lib/session";
import { signOut } from "./actions";
import { NavLink } from "./NavLink";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  const signedIn = authMode() === "on";
  return (
    <div className="vx-console relative min-h-dvh">
      <div className="vx-backdrop vx-backdrop-fixed" aria-hidden="true" />
      <Spotlight />

      <header className="vx-header sticky top-0 z-30">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-2 px-4 py-3 sm:gap-4 sm:px-6">
          <Link href="/" className="flex shrink-0 items-center gap-2.5" aria-label="VEXReach Console, overview">
            <svg viewBox="0 0 28 28" className="h-7 w-7" aria-hidden="true">
              <path d="M6 19 13 8l9 6-7 8z" fill="none" stroke="rgba(196,165,255,0.45)" strokeWidth="1" />
              <circle cx="6" cy="19" r="2.2" fill="#f3ecff" />
              <circle cx="13" cy="8" r="2.6" fill="#c4a5ff" className="vx-brand-pulse" />
              <circle cx="22" cy="14" r="2" fill="#a77bf3" />
              <circle cx="15" cy="22" r="1.6" fill="#e9d5ff" />
            </svg>
            {/* Below 380px only the mark shows, so the signed-in header fits a 320px screen. */}
            <span className="font-display text-[17px] tracking-tight text-ink max-[379px]:hidden">VEXReach</span>
            <span className="hidden text-[10px] uppercase tracking-[0.28em] text-accent/80 sm:inline">Console</span>
          </Link>
          <nav aria-label="Primary" className="flex items-center gap-0.5 text-sm sm:gap-1">
            <NavLink href="/" match={["/", "/assessments"]}>
              Overview
            </NavLink>
            <NavLink href="/new" match={["/new", "/jobs"]}>
              New<span className="max-sm:sr-only"> assessment</span>
            </NavLink>
            {signedIn && (
              <form action={signOut} className="ml-1 sm:ml-2">
                <button
                  type="submit"
                  className="whitespace-nowrap rounded-lg border border-white/10 px-2.5 py-1.5 text-xs text-mist-400 transition-colors hover:border-accent/50 hover:text-ink sm:px-3"
                >
                  Sign out
                </button>
              </form>
            )}
          </nav>
        </div>
      </header>

      <main className="relative z-10 mx-auto max-w-7xl px-6 py-8">{children}</main>

      <footer className="relative z-10 mx-auto max-w-7xl px-6 pb-10 text-xs text-mist-500">
        Verdicts come only from the backend&apos;s deterministic OpenVEX policy. A reachable path does not establish
        exploitability.
      </footer>
    </div>
  );
}
