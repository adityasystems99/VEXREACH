import Link from "next/link";
import type { ReactNode } from "react";
import { authMode } from "@/lib/session";
import { signOut } from "./actions";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  const signedIn = authMode() === "on";
  return (
    <>
      <header className="sticky top-0 z-10 border-b border-navy-800 bg-graphite/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-3">
          <Link href="/" className="flex items-baseline gap-2">
            <span className="text-base font-semibold tracking-wide text-signal-ice">VEXReach</span>
            <span className="text-xs uppercase tracking-[0.2em] text-signal-blue">Console</span>
          </Link>
          <nav className="flex items-center gap-5 text-sm text-slate-400">
            <Link href="/" className="hover:text-signal-ice">
              Assessments
            </Link>
            <Link href="/new" className="hover:text-signal-ice">
              New assessment
            </Link>
            {signedIn && (
              <form action={signOut}>
                <button
                  type="submit"
                  className="rounded-md border border-navy-700 px-2.5 py-1 text-xs text-slate-400 transition-colors hover:border-violet-400/60 hover:text-signal-ice"
                >
                  Sign out
                </button>
              </form>
            )}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-6 py-8">{children}</main>
      <footer className="mx-auto max-w-7xl px-6 pb-10 text-xs text-slate-600">
        Verdicts come only from the backend&apos;s deterministic OpenVEX policy. A reachable path does not
        establish exploitability.
      </footer>
    </>
  );
}
