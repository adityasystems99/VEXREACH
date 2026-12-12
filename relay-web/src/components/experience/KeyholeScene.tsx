"use client";

import { forwardRef } from "react";

interface KeyholeSceneProps {
  /** Ref controlled by the master GSAP timeline via radial/polygon clip & opacity */
  overlayRef?: React.Ref<HTMLDivElement>;
}

/**
 * Scene 1 — Narrow illuminated keyhole portal framing the botanical night field before widening full-screen.
 * Driven via GPU opacity + inner keyhole ring transform to avoid layout thrash.
 */
export const KeyholeScene = forwardRef<HTMLDivElement, KeyholeSceneProps>(
  function KeyholeScene(_props, ref) {
    return (
      <div
        ref={ref}
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-20 flex items-center justify-center will-change-transform"
        style={{ opacity: 1 }}
      >
        {/* Outer darkness frame with smooth radial keyhole silhouette */}
        <svg
          viewBox="0 0 1000 1000"
          preserveAspectRatio="xMidYMid slice"
          className="h-full w-full"
        >
          <defs>
            <mask id="keyhole-portal-mask">
              <rect width="1000" height="1000" fill="white" />
              {/* Classic architectural keyhole cutout centered at (500, 445) */}
              <g id="keyhole-cutout">
                <circle cx="500" cy="405" r="96" fill="black" />
                <path
                  d="M466 476 L534 476 L562 678 L438 678 Z"
                  fill="black"
                />
              </g>
            </mask>
            <radialGradient id="keyhole-rim-glow" cx="50%" cy="46%" r="35%">
              <stop offset="0%" stopColor="rgba(247,207,134,0.22)" />
              <stop offset="100%" stopColor="rgba(247,207,134,0)" />
            </radialGradient>
          </defs>

          <rect
            width="1000"
            height="1000"
            fill="#020307"
            mask="url(#keyhole-portal-mask)"
          />
          <g stroke="rgba(247, 207, 134, 0.34)" strokeWidth="1.2" fill="none">
            <path d="M446 478 A96 96 0 1 1 554 478 L562 678 L438 678 Z" />
          </g>
          <rect width="1000" height="1000" fill="url(#keyhole-rim-glow)" opacity="0.5" />
        </svg>
      </div>
    );
  }
);
