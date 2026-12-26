"use client";

import { Activity, Menu, Terminal, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { SITE_CONFIG } from "@/config/site";

interface NavbarProps {
  backendConnected?: boolean | null;
}

export function Navbar({ backendConnected = null }: NavbarProps) {
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-graphite/92 backdrop-blur-md">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:border focus:border-signal-blue focus:bg-navy-950 focus:px-3 focus:py-2 focus:font-mono focus:text-xs focus:text-signal-ice"
      >
        Skip to content
      </a>
      <nav
        aria-label="Primary Navigation"
        className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8"
      >
        <Link href="/" className="flex items-center gap-3 text-signal-ice">
          {/* Precision SVG dependency-node brand glyph */}
          <svg
            viewBox="0 0 36 36"
            className="h-7 w-7 shrink-0"
            fill="none"
            aria-hidden="true"
          >
            <rect
              x="1"
              y="1"
              width="34"
              height="34"
              rx="2"
              stroke="rgba(56,189,248,0.35)"
              fill="#0A111F"
            />
            <path
              d="M9 11 L18 25 L27 11"
              stroke="#38BDF8"
              strokeWidth="1.6"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx="9" cy="11" r="2.2" fill="#F8FAFC" />
            <circle cx="27" cy="11" r="2.2" fill="#38BDF8" />
            <circle cx="18" cy="25" r="2.5" fill="#F59E0B" />
          </svg>
          <div className="leading-none">
            <span className="font-mono text-sm font-semibold tracking-wider text-signal-ice">
              VEXReach
            </span>
            <span className="mt-1 block font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">
              Vulnerability Intelligence
            </span>
          </div>
        </Link>

        {/* Desktop links */}
        <div className="hidden md:flex items-center gap-5 lg:gap-6">
          {SITE_CONFIG.navItems
            .filter((n) => n.configured)
            .map((item) =>
              item.external ? (
                <a
                  key={item.label}
                  href={item.href}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono text-xs uppercase tracking-[0.14em] text-slate-300 transition-colors hover:text-signal-blue"
                >
                  {item.label}
                </a>
              ) : (
                <Link
                  key={item.label}
                  href={item.href}
                  className="font-mono text-xs uppercase tracking-[0.14em] text-slate-300 transition-colors hover:text-signal-blue"
                >
                  {item.label}
                </Link>
              )
            )}

          <a
            href="#integration"
            className={`inline-flex items-center gap-1.5 border px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider transition ${backendConnected
                ? "border-signal-emerald/45 bg-signal-emerald/10 text-emerald-300"
                : "border-signal-amber/40 bg-signal-amber/10 text-amber-200"
              }`}
          >
            <Activity className="h-3 w-3" />
            <span>
              {backendConnected === null
                ? "Probing API"
                : backendConnected
                  ? "Backend Live"
                  : "Simulated Mode"}
            </span>
          </a>
        </div>

        {/* Mobile menu button */}
        <button
          type="button"
          onClick={() => setMenuOpen((p) => !p)}
          aria-expanded={menuOpen}
          aria-controls="vex-mobile-nav"
          aria-label={menuOpen ? "Close navigation" : "Open navigation"}
          className="inline-flex md:hidden items-center justify-center border border-slate-700 bg-navy-950 p-2 text-slate-200 hover:border-signal-blue"
        >
          {menuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </nav>

      {menuOpen && (
        <div
          id="vex-mobile-nav"
          className="border-t border-slate-800 bg-navy-950 px-5 py-4 md:hidden"
        >
          <div className="flex flex-col space-y-3">
            {SITE_CONFIG.navItems
              .filter((n) => n.configured)
              .map((item) => (
                <Link
                  key={item.label}
                  href={item.href}
                  onClick={() => setMenuOpen(false)}
                  className="flex items-center justify-between border-b border-slate-800/70 pb-2.5 font-mono text-xs uppercase tracking-wider text-slate-200"
                >
                  <span>{item.label}</span>
                  <Terminal className="h-3.5 w-3.5 text-signal-blue/70" />
                </Link>
              ))}
          </div>
        </div>
      )}
    </header>
  );
}
