"use client";

import { useMemo } from "react";
import { ANIMATION_SETTINGS } from "@/config/animation-settings";

export interface SeedSpec {
  readonly id: number;
  readonly angleDeg: number;
  readonly radius: number;
  readonly stemLength: number;
  readonly releaseDelay: number;
  readonly driftX: number;
  readonly driftY: number;
  readonly spinDeg: number;
  readonly mobileVisible: boolean;
}

function seededRand(n: number): number {
  const x = Math.sin(n * 91.345 + 17.13) * 43758.5453;
  return x - Math.floor(x);
}

interface SeedDispersalProps {
  setSeedRef: (index: number) => (el: SVGGElement | null) => void;
  headRingRef: React.Ref<SVGGElement>;
}

/**
 * Scene 3 — Precision vector dandelion pappus seeds organized in radial phyllotaxis,
 * each releasing along a distinct encrypted-relay trajectory as scroll progresses.
 */
export function SeedDispersal({ setSeedRef, headRingRef }: SeedDispersalProps) {
  const seeds = useMemo<readonly SeedSpec[]>(() => {
    const count = ANIMATION_SETTINGS.dandelionSeedsDesktop;
    const specs: SeedSpec[] = [];
    for (let i = 0; i < count; i++) {
      const goldenAngle = i * 137.508;
      const tier = Math.sqrt((i + 1) / count);
      const r1 = seededRand(i + 11);
      const r2 = seededRand(i + 53);
      const angleRad = (goldenAngle * Math.PI) / 180;
      // Bias trajectories upward & rightward as light breeze lifts payloads across the relay sky
      const driftDist = 220 + r1 * 260;
      const driftAngle = angleRad * 0.45 - 0.55 + (r2 - 0.5) * 0.9;

      specs.push({
        id: i,
        angleDeg: goldenAngle % 360,
        radius: 16 + tier * 58,
        stemLength: 42 + tier * 36,
        releaseDelay: (i % 9) * 0.08 + r1 * 0.25,
        driftX: Math.round(Math.cos(driftAngle) * driftDist + 95),
        driftY: Math.round(Math.sin(driftAngle) * driftDist - 120),
        spinDeg: Math.round((r2 - 0.5) * 260),
        mobileVisible: i < ANIMATION_SETTINGS.dandelionSeedsMobile,
      });
    }
    return specs;
  }, []);

  return (
    <g ref={headRingRef}>
      {/* Delicate outer luminous aura silhouette of the intact puff */}
      <circle
        cx="0"
        cy="0"
        r="102"
        fill="none"
        stroke="rgba(253, 231, 183, 0.14)"
        strokeWidth="0.9"
        strokeDasharray="2 5"
      />

      {seeds.map((seed, index) => {
        const rad = (seed.angleDeg * Math.PI) / 180;
        const tipX = Math.cos(rad) * seed.stemLength;
        const tipY = Math.sin(rad) * seed.stemLength;
        const perpX = -Math.sin(rad);
        const perpY = Math.cos(rad);
        const dirX = Math.cos(rad);
        const dirY = Math.sin(rad);

        // Pappus parachute filaments at the tip of the seed stalk
        const pappusLeftX = tipX + dirX * 14 + perpX * 12;
        const pappusLeftY = tipY + dirY * 14 + perpY * 12;
        const pappusRightX = tipX + dirX * 14 - perpX * 12;
        const pappusRightY = tipY + dirY * 14 - perpY * 12;
        const pappusMidX = tipX + dirX * 16;
        const pappusMidY = tipY + dirY * 16;

        return (
          <g
            key={seed.id}
            ref={setSeedRef(index)}
            data-drift-x={seed.driftX}
            data-drift-y={seed.driftY}
            data-spin={seed.spinDeg}
            data-delay={seed.releaseDelay.toFixed(2)}
            className={seed.mobileVisible ? "block" : "hidden sm:block"}
            style={{ transformOrigin: "0px 0px" }}
          >
            {/* Thin glowing achene stem */}
            <line
              x1={dirX * 14}
              y1={dirY * 14}
              x2={tipX}
              y2={tipY}
              stroke="rgba(244, 239, 230, 0.58)"
              strokeWidth="0.85"
            />
            {/* Seed base droplet near core */}
            <circle cx={dirX * 17} cy={dirY * 17} r="1.4" fill="#f7cf86" opacity="0.85" />
            {/* Pappus crown filaments */}
            <path
              d={`M ${pappusLeftX} ${pappusLeftY} Q ${tipX + dirX * 4} ${tipY + dirY * 4} ${pappusRightX} ${pappusRightY} M ${tipX} ${tipY} L ${pappusMidX} ${pappusMidY}`}
              stroke="#fff7e2"
              strokeWidth="0.85"
              strokeLinecap="round"
              fill="none"
              opacity="0.82"
            />
            {/* Tiny radiant node at filament apex */}
            <circle cx={pappusMidX} cy={pappusMidY} r="1.3" fill="#fde7b7" opacity="0.9" />
          </g>
        );
      })}
    </g>
  );
}
