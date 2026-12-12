"use client";

import { forwardRef } from "react";

interface DandelionSceneProps {
  swayRef: React.Ref<SVGGElement>;
  headTurnRef: React.Ref<SVGGElement>;
  coreGlowRef: React.Ref<SVGCircleElement>;
  children?: React.ReactNode;
}

/**
 * Luminous dandelion botanical stem, leaves, glowing torus core, and container for dynamic seeds/flower/iris.
 * Built inside one unified 600x760 SVG stage centered at the crown (300, 275) for smooth continuity.
 */
export const DandelionScene = forwardRef<SVGSVGElement, DandelionSceneProps>(
  function DandelionScene({ swayRef, headTurnRef, coreGlowRef, children }, ref) {
    return (
      <svg
        ref={ref}
        viewBox="0 0 600 760"
        className="h-[72vh] w-[min(92vw,600px)] sm:h-[78vh] overflow-visible select-none"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="stem-lumen" x1="300" y1="275" x2="300" y2="750" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#fde7b7" stopOpacity="0.95" />
            <stop offset="35%" stopColor="#d7ba82" stopOpacity="0.6" />
            <stop offset="100%" stopColor="#2c3e66" stopOpacity="0.32" />
          </linearGradient>

          <radialGradient id="core-amber-halo" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#fff7e2" stopOpacity="0.95" />
            <stop offset="35%" stopColor="#f7cf86" stopOpacity="0.55" />
            <stop offset="70%" stopColor="#d48f2a" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#091124" stopOpacity="0" />
          </radialGradient>

          <filter id="soft-botanical-glow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Sway group pivoted at bottom root of plant (300, 740) */}
        <g ref={swayRef} style={{ transformOrigin: "300px 740px" }}>
          {/* Slender luminous hollow stem */}
          <path
            d="M300 740 C297 610, 305 460, 300 282"
            stroke="url(#stem-lumen)"
            strokeWidth="3.2"
            fill="none"
            strokeLinecap="round"
            filter="url(#soft-botanical-glow)"
          />
          <path
            d="M300 740 C298 610, 303 460, 300 282"
            stroke="#fff4db"
            strokeWidth="0.9"
            opacity="0.55"
            fill="none"
          />

          {/* Subtle toothed basal leaves drawn in fine pale midnight-gold lines */}
          <g stroke="rgba(215, 198, 165, 0.34)" strokeWidth="1.2" fill="rgba(16, 27, 54, 0.35)">
            <path d="M298 690 Q242 666 196 688 Q232 642 299 676 Z" />
            <path d="M302 686 Q362 660 408 684 Q370 638 301 672 Z" />
            <path d="M299 712 Q256 710 218 730 Q254 694 299 702 Z" />
          </g>

          {/* Crown center (300, 275): holds glowing core, attached/dispersing seeds, unfolding flower, and iris */}
          <g transform="translate(300, 275)">
            {/* Atmospheric core glow */}
            <circle
              ref={coreGlowRef}
              cx="0"
              cy="0"
              r="76"
              fill="url(#core-amber-halo)"
              opacity="0.7"
            />

            {/* Seed head rotation container */}
            <g ref={headTurnRef} style={{ transformOrigin: "0px 0px" }}>
              {/* Inner honeycomb receptacle core */}
              <circle
                cx="0"
                cy="0"
                r="14"
                fill="#1a120a"
                stroke="#f7cf86"
                strokeWidth="1.6"
                opacity="0.95"
              />
              <circle cx="0" cy="0" r="6" fill="#fff6df" opacity="0.85" />
            </g>

            {/* Layered children: SeedDispersal, FlowerTransformation, IrisScene */}
            {children}
          </g>
        </g>
      </svg>
    );
  }
);
