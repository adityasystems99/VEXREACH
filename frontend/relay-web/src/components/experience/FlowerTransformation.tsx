"use client";

import { useMemo } from "react";
import { ANIMATION_SETTINGS } from "@/config/animation-settings";

interface PetalSpec {
  readonly id: number;
  readonly angleDeg: number;
  readonly length: number;
  readonly width: number;
  readonly isInner: boolean;
}

interface FlowerTransformationProps {
  flowerGroupRef: React.Ref<SVGGElement>;
  setPetalRef: (index: number) => (el: SVGGElement | null) => void;
}

/**
 * Scene 4 — Luminous geometric-botanical flower opening cleanly at the dandelion receptacle core,
 * symbolizing separation of identity and transport layers.
 */
export function FlowerTransformation({
  flowerGroupRef,
  setPetalRef,
}: FlowerTransformationProps) {
  const petals = useMemo<readonly PetalSpec[]>(() => {
    const count = ANIMATION_SETTINGS.flowerPetalsCount;
    const list: PetalSpec[] = [];
    for (let i = 0; i < count; i++) {
      const isInner = i >= count / 2;
      const layerCount = count / 2;
      const layerIdx = isInner ? i - layerCount : i;
      const angle = (360 / layerCount) * layerIdx + (isInner ? 360 / count : 0);
      list.push({
        id: i,
        angleDeg: angle,
        length: isInner ? 76 : 112,
        width: isInner ? 26 : 36,
        isInner,
      });
    }
    return list;
  }, []);

  return (
    <g
      ref={flowerGroupRef}
      style={{ opacity: 0, transform: "scale(0.35)", transformOrigin: "0px 0px" }}
    >
      <defs>
        <linearGradient id="petal-lumen-outer" x1="0" y1="0" x2="0" y2="-112" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#f7cf86" stopOpacity="0.65" />
          <stop offset="55%" stopColor="#fde7b7" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#9ab6ec" stopOpacity="0.06" />
        </linearGradient>
        <linearGradient id="petal-lumen-inner" x1="0" y1="0" x2="0" y2="-76" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fff7e2" stopOpacity="0.88" />
          <stop offset="65%" stopColor="#f7cf86" stopOpacity="0.34" />
          <stop offset="100%" stopColor="#f7cf86" stopOpacity="0.08" />
        </linearGradient>
      </defs>

      {petals.map((petal, idx) => (
        <g
          key={petal.id}
          transform={`rotate(${petal.angleDeg})`}
        >
          <g
            ref={setPetalRef(idx)}
            data-inner={petal.isInner ? "1" : "0"}
            style={{ transformOrigin: "0px 0px" }}
          >
            {/* Pointed luminous petal silhouette unfolding radially upward along local -Y */}
            <path
              d={`M 0 0 C -${petal.width} -${petal.length * 0.38}, -${petal.width * 0.65} -${petal.length * 0.84}, 0 -${petal.length} C ${petal.width * 0.65} -${petal.length * 0.84}, ${petal.width} -${petal.length * 0.38}, 0 0 Z`}
              fill={
                petal.isInner
                  ? "url(#petal-lumen-inner)"
                  : "url(#petal-lumen-outer)"
              }
              stroke={petal.isInner ? "#fff2cf" : "#f7cf86"}
              strokeWidth={petal.isInner ? "1" : "0.8"}
              strokeOpacity={petal.isInner ? "0.72" : "0.52"}
            />
            {/* Fine central vein glowing softly inside each petal */}
            <line
              x1="0"
              y1="-6"
              x2="0"
              y2={-petal.length * 0.88}
              stroke="#fff8ea"
              strokeWidth="0.65"
              strokeOpacity="0.48"
            />
          </g>
        </g>
      ))}
    </g>
  );
}
