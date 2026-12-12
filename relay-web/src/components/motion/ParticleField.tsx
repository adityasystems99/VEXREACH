"use client";

import { useMemo } from "react";
import { ANIMATION_SETTINGS } from "@/config/animation-settings";

interface Mote {
  readonly id: number;
  readonly leftPct: number;
  readonly topPct: number;
  readonly sizePx: number;
  readonly durationS: number;
  readonly delayS: number;
  readonly warm: boolean;
  readonly mobileVisible: boolean;
}

/** Deterministic PRNG so SSR and client hydration produce identical initial atmospheric positions. */
function seededUnit(seed: number): number {
  const x = Math.sin(seed * 12.9898 + 78.233) * 43758.5453;
  return x - Math.floor(x);
}

export function ParticleField() {
  const motes = useMemo<readonly Mote[]>(() => {
    const count = ANIMATION_SETTINGS.ambientParticlesDesktop;
    const list: Mote[] = [];
    for (let i = 0; i < count; i++) {
      const r1 = seededUnit(i + 1);
      const r2 = seededUnit(i + 101);
      const r3 = seededUnit(i + 201);
      const r4 = seededUnit(i + 301);
      list.push({
        id: i,
        leftPct: Math.round(r1 * 980) / 10,
        topPct: Math.round(r2 * 940) / 10,
        sizePx: r3 > 0.78 ? 2.5 : 1.5,
        durationS: 7 + Math.round(r4 * 80) / 10,
        delayS: -Math.round(r1 * 80) / 10,
        warm: r3 > 0.62,
        mobileVisible: i < ANIMATION_SETTINGS.ambientParticlesMobile,
      });
    }
    return list;
  }, []);

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
    >
      {motes.map((m) => (
        <span
          key={m.id}
          className={`mote-drift absolute rounded-full ${
            m.mobileVisible ? "block" : "hidden md:block"
          }`}
          style={
            {
              left: `${m.leftPct}%`,
              top: `${m.topPct}%`,
              width: `${m.sizePx}px`,
              height: `${m.sizePx}px`,
              backgroundColor: m.warm
                ? "rgba(247, 207, 134, 0.72)"
                : "rgba(219, 231, 255, 0.55)",
              boxShadow: m.warm
                ? "0 0 8px rgba(247, 207, 134, 0.45)"
                : "0 0 6px rgba(173, 201, 255, 0.3)",
              "--mote-dur": `${m.durationS}s`,
              "--mote-delay": `${m.delayS}s`,
            } as React.CSSProperties
          }
        />
      ))}
    </div>
  );
}
