"use client";

import { Menu, X } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { SignatureS } from "@/components/typography/SignatureS";
import { SITE_CONFIG } from "@/config/copy";
import type { SceneDefinition } from "@/config/scenes";

interface NavigationProps {
  activeScene?: SceneDefinition;
  scrollProgress?: number;
  onSelectScene?: (scene: SceneDefinition) => void;
  scenes?: readonly SceneDefinition[];
}

export function Navigation({
  activeScene,
  scrollProgress = 0,
  onSelectScene,
  scenes,
}: NavigationProps) {
  const pathname = usePathname();
  const [drawerOpen, setDrawerOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setDrawerOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <header className="fixed inset-x-0 top-0 z-40">
      {/* Hairline progress bar across top viewport edge when inside scroll stage */}
      {activeScene && (
        <div
          aria-hidden="true"
          className="h-[1.5px] w-full bg-white/[0.06] overflow-hidden"
        >
          <div
            className="h-full origin-left bg-gradient-to-r from-ambercore-500/70 via-ambercore-200 to-ivory/80 transition-transform duration-75 will-change-transform"
            style={{ transform: `scaleX(${Math.max(0.02, Math.min(1, scrollProgress))})` }}
          />
        </div>
      )}

      <nav
        aria-label="Primary Navigation"
        className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4 sm:px-8"
      >
        <Link
          href="/"
          className="group flex items-center gap-3 text-ivory/90 transition-colors hover:text-ivory"
        >
          <SignatureS variant="mark" className="transition-transform duration-500 group-hover:scale-105" />
          <div className="flex flex-col leading-none">
            <span className="font-serif text-base tracking-[0.06em] text-ivory">
              {SITE_CONFIG.codename}
            </span>
            <span className="mt-1 text-[10px] uppercase tracking-[0.24em] text-slate-400">
              {SITE_CONFIG.protocolName}
            </span>
          </div>
        </Link>

        {/* Subtle scene indicator inside film experience */}
        {activeScene && (
          <div className="hidden lg:flex items-center gap-3 text-[11px] uppercase tracking-[0.24em] text-slate-400">
            <span className="text-ambercore-300/90 font-medium">
              {activeScene.numeral} / VI
            </span>
            <span className="h-3 w-[1px] bg-white/15" />
            <span className="text-ivory/80">{activeScene.title}</span>
          </div>
        )}

        {/* Desktop links */}
        <div className="hidden md:flex items-center gap-7">
          {SITE_CONFIG.navigation
            .filter((item) => item.enabled)
            .map((item) => {
              const isCurrent = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`text-xs uppercase tracking-[0.2em] transition-colors ${
                    isCurrent
                      ? "text-ambercore-300"
                      : "text-slate-300/75 hover:text-ivory"
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
        </div>

        {/* Mobile menu toggle */}
        <button
          type="button"
          onClick={() => setDrawerOpen((prev) => !prev)}
          aria-expanded={drawerOpen}
          aria-controls="mobile-relay-menu"
          aria-label={drawerOpen ? "Close navigation menu" : "Open navigation menu"}
          className="inline-flex md:hidden items-center justify-center rounded-full border border-white/15 bg-obsidian/60 p-2 text-ivory/85 backdrop-blur-md transition hover:border-ambercore-300/50 hover:text-ambercore-200"
        >
          {drawerOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </nav>

      {/* Mobile full-screen atmospheric drawer */}
      {drawerOpen && (
        <div
          id="mobile-relay-menu"
          role="dialog"
          aria-label="Mobile Navigation"
          className="fixed inset-0 top-[62px] z-40 flex flex-col justify-between bg-obsidian/95 px-6 py-8 backdrop-blur-xl md:hidden"
        >
          <div className="space-y-6">
            {SITE_CONFIG.navigation
              .filter((item) => item.enabled)
              .map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setDrawerOpen(false)}
                  className="block border-b border-white/10 pb-4"
                >
                  <div className="font-serif text-2xl text-ivory">{item.label}</div>
                  <p className="mt-1 text-xs text-slate-400">{item.description}</p>
                </Link>
              ))}

            {scenes && onSelectScene && (
              <div className="pt-2">
                <p className="mb-3 text-[10px] uppercase tracking-[0.25em] text-ambercore-300/80">
                  Scenes
                </p>
                <div className="grid grid-cols-2 gap-2.5">
                  {scenes.map((sc) => (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => {
                        onSelectScene(sc);
                        setDrawerOpen(false);
                      }}
                      className={`border px-3 py-2 text-left text-xs transition ${
                        activeScene?.id === sc.id
                          ? "border-ambercore-400/60 bg-ambercore-500/10 text-ambercore-200"
                          : "border-white/10 text-slate-300 hover:border-white/25"
                      }`}
                    >
                      <span className="mr-1.5 text-ambercore-300/80">{sc.numeral}.</span>
                      {sc.title}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
          <p className="text-[11px] uppercase tracking-[0.22em] text-slate-500">
            {SITE_CONFIG.protocolName} · Draft Launch Experience
          </p>
        </div>
      )}
    </header>
  );
}
