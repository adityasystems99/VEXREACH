"use client";

import { ANIMATION_SETTINGS, IRIS_READINGS } from "@/config/animation-settings";

interface IrisSceneProps {
  irisGroupRef: React.Ref<SVGGElement>;
  apertureRingRef: React.Ref<SVGGElement>;
  setReadingRef: (index: number) => (el: SVGGElement | null) => void;
}

/**
 * Scene 5 — Botanical flower condenses into a geometric night-blue & amber optical iris,
 * casting abstract protocol readings & geometric fragments outward along fading motion trails.
 */
export function IrisScene({
  irisGroupRef,
  apertureRingRef,
  setReadingRef,
}: IrisSceneProps) {
  const irisBlades = Array.from({ length: 12 }, (_, i) => i * 30);
  const readings = IRIS_READINGS.slice(0, ANIMATION_SETTINGS.irisReadingsCount);

  return (
    <g
      ref={irisGroupRef}
      style={{ opacity: 0, transform: "scale(0.55)", transformOrigin: "0px 0px" }}
    >
      {/* Concentric outer optical calibration hairlines */}
      <circle
        cx="0"
        cy="0"
        r="158"
        fill="none"
        stroke="rgba(162, 190, 245, 0.2)"
        strokeWidth="0.8"
        strokeDasharray="3 7"
      />
      <circle
        cx="0"
        cy="0"
        r="116"
        fill="none"
        stroke="rgba(247, 207, 134, 0.34)"
        strokeWidth="1"
      />
      <circle
        cx="0"
        cy="0"
        r="68"
        fill="rgba(3, 5, 11, 0.88)"
        stroke="rgba(255, 247, 226, 0.55)"
        strokeWidth="1.2"
      />

      {/* Gathering diaphragm aperture blades */}
      <g ref={apertureRingRef} style={{ transformOrigin: "0px 0px" }}>
        {irisBlades.map((deg) => (
          <path
            key={deg}
            transform={`rotate(${deg})`}
            d="M 28 -16 L 114 -34 L 94 26 L 24 8 Z"
            fill="rgba(12, 22, 46, 0.52)"
            stroke="rgba(247, 207, 134, 0.28)"
            strokeWidth="0.75"
          />
        ))}
      </g>

      {/* Luminous pupil core */}
      <circle
        cx="0"
        cy="0"
        r="24"
        fill="#020308"
        stroke="#fde7b7"
        strokeWidth="1.2"
        opacity="0.92"
      />
      <circle cx="0" cy="0" r="4" fill="#fff7e2" opacity="0.9" />

      {/* Telemetry readings & trajectory trails drifting outward with departing petals */}
      {readings.map((token, idx) => {
        const rad = (token.angleDeg * Math.PI) / 180;
        const dx = Math.round(Math.cos(rad) * token.distance);
        const dy = Math.round(Math.sin(rad) * token.distance);
        const sx = Math.round(Math.cos(rad) * 76);
        const sy = Math.round(Math.sin(rad) * 76);

        return (
          <g
            key={token.label}
            ref={setReadingRef(idx)}
            data-target-x={dx}
            data-target-y={dy}
            data-start-x={sx}
            data-start-y={sy}
            style={{ opacity: 0 }}
          >
            {/* Motion trail line */}
            <line
              x1={sx - dx}
              y1={sy - dy}
              x2="0"
              y2="0"
              stroke="rgba(247, 207, 134, 0.35)"
              strokeWidth="0.75"
              strokeDasharray="2 4"
            />
            <circle cx="0" cy="0" r="2.2" fill="#f7cf86" />
            <text
              x="9"
              y="-3"
              fill="#f4efe6"
              fontSize="8.5"
              letterSpacing="1.6"
              fontFamily="Inter, sans-serif"
              opacity="0.82"
            >
              {token.label}
            </text>
            <text
              x="9"
              y="7"
              fill="#f7cf86"
              fontSize="7.5"
              letterSpacing="0.8"
              fontFamily="Inter, sans-serif"
              opacity="0.65"
            >
              {token.value}
            </text>
          </g>
        );
      })}
    </g>
  );
}
