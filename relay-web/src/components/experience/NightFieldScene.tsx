"use client";

import { forwardRef } from "react";

interface NightFieldSceneProps {
  fireRef: React.Ref<HTMLDivElement>;
}

/**
 * Scene 2 — Distant night field silhouettes and creeping atmospheric ember/fire front along the horizon.
 */
export const NightFieldScene = forwardRef<HTMLDivElement, NightFieldSceneProps>(
  function NightFieldScene({ fireRef }, ref) {
    return (
      <div
        ref={ref}
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-0 overflow-hidden"
      >
        {/* Cool deep midnight horizon haze */}
        <div
          className="absolute inset-x-0 bottom-0 h-[42%]"
          style={{
            background:
              "linear-gradient(to top, rgba(3,5,11,0.98) 0%, rgba(8,16,35,0.6) 55%, transparent 100%)",
          }}
        />

        {/* Atmospheric distant fire front creeping across the horizon line */}
        <div
          ref={fireRef}
          className="absolute inset-x-[-10%] bottom-[12%] h-[34%] will-change-transform"
          style={{ opacity: 0.08, transform: "translate3d(18%, 0, 0)" }}
        >
          <div
            className="h-full w-full"
            style={{
              background:
                "radial-gradient(ellipse 68% 44% at 62% 82%, rgba(235, 118, 36, 0.36) 0%, rgba(196, 74, 22, 0.16) 44%, transparent 76%)",
            }}
          />
          <div
            className="absolute inset-x-[15%] bottom-[8%] h-[2px]"
            style={{
              background:
                "linear-gradient(90deg, transparent 0%, rgba(247, 179, 86, 0.45) 45%, rgba(232, 92, 28, 0.55) 70%, transparent 100%)",
              filter: "blur(2px)",
            }}
          />
        </div>

        {/* Fine botanical silhouette grass blades along bottom rim */}
        <svg
          viewBox="0 0 1440 280"
          preserveAspectRatio="none"
          className="absolute inset-x-0 bottom-0 h-36 sm:h-48 w-full opacity-65"
        >
          <path
            d="M0,280 L0,236 Q180,224 360,238 T720,230 T1080,242 T1440,228 L1440,280 Z"
            fill="#020307"
          />
          <g stroke="#0e172c" strokeWidth="1.5" fill="none" strokeLinecap="round">
            <path d="M90,260 Q98,215 112,188" />
            <path d="M126,264 Q122,222 108,200" />
            <path d="M260,256 Q272,210 292,178" />
            <path d="M390,260 Q382,218 368,195" />
            <path d="M1040,262 Q1050,214 1068,184" />
            <path d="M1190,258 Q1182,222 1170,196" />
            <path d="M1310,262 Q1322,210 1336,180" />
          </g>
        </svg>
      </div>
    );
  }
);
