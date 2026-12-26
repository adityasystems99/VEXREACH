"use client";

import { motion, useReducedMotion } from "framer-motion";
import { useId } from "react";

interface SignatureSProps {
  /** "mark" = compact header/footer glyph; "drop" = luminous headline initial letter */
  variant?: "mark" | "drop";
  className?: string;
  glow?: boolean;
}

/**
 * Custom calligraphic SVG Script "S" — recurring typographic signature of the protocol.
 */
export function SignatureS({
  variant = "mark",
  className = "",
  glow = true,
}: SignatureSProps) {
  const uid = useId().replace(/:/g, "");
  const gradId = `sig-s-grad-${uid}`;
  const glowId = `sig-s-glow-${uid}`;
  const prefersReduced = useReducedMotion();

  const dimensions =
    variant === "drop"
      ? "h-[1.08em] w-[0.86em] inline-block align-[-0.11em] mr-[-0.04em]"
      : "h-7 w-6 inline-block";

  return (
    <svg
      viewBox="0 0 110 136"
      fill="none"
      aria-hidden="true"
      className={`${dimensions} select-none ${className}`}
    >
      <defs>
        <linearGradient id={gradId} x1="18" y1="10" x2="92" y2="124" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fff4db" />
          <stop offset="48%" stopColor="#f7cf86" />
          <stop offset="100%" stopColor="#d48f2a" />
        </linearGradient>
        {glow && (
          <filter id={glowId} x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3.2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        )}
      </defs>

      {/* Delicate outer luminous calligraphic spine */}
      <motion.path
        d="M84 31 C86 15, 65 10, 49 18 C32 27, 29 48, 47 59 C65 70, 89 75, 86 98 C83 118, 56 127, 36 120 C21 115, 16 101, 25 91 C31 85, 39 87, 38 94"
        stroke={`url(#${gradId})`}
        strokeWidth={variant === "drop" ? "4.6" : "5.2"}
        strokeLinecap="round"
        strokeLinejoin="round"
        filter={glow ? `url(#${glowId})` : undefined}
        initial={prefersReduced ? false : { pathLength: 0.2, opacity: 0.7 }}
        animate={{ pathLength: 1, opacity: 1 }}
        transition={{ duration: prefersReduced ? 0 : 1.15, ease: [0.22, 1, 0.36, 1] }}
      />

      {/* Fine upper botanical terminal & inner ribbon hairline */}
      <path
        d="M84 31 C80 41, 69 40, 72 31 C74 26, 79 26, 81 29"
        stroke={`url(#${gradId})`}
        strokeWidth="2.4"
        strokeLinecap="round"
        opacity="0.88"
      />
      <path
        d="M52 17 C36 27, 34 45, 51 56 C67 66, 91 73, 88 97"
        stroke="#fff8ea"
        strokeWidth="1.2"
        strokeLinecap="round"
        opacity="0.55"
      />
    </svg>
  );
}
