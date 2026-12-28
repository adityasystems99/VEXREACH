/**
 * Dashboard figures: stat tiles, the rolling number and the meter (the sparkline is a client
 * component in Sparkline.tsx). Motion is CSS only and switches off under prefers-reduced-motion.
 */
import Link from "next/link";
import type { CSSProperties, ReactNode } from "react";

/** Digits rise into place on first paint. Screen readers get the plain value. */
export function RollingNumber({ value, delay = 0 }: { value: string; delay?: number }) {
  return (
    <span className="vx-roll">
      <span className="sr-only">{value}</span>
      <span aria-hidden="true" className="vx-roll-track">
        {Array.from(value).map((ch, i) => (
          <span key={i} className="vx-roll-ch" style={{ animationDelay: `${delay + i * 45}ms` }}>
            {ch === " " ? " " : ch}
          </span>
        ))}
      </span>
    </span>
  );
}

/**
 * One headline figure: label, value, optional detail line, optional plot (sparkline or
 * meter) and an optional link that makes the whole tile clickable.
 */
export function StatTile({
  label,
  hint,
  value,
  hero = false,
  detail,
  plot,
  href,
  linkLabel,
  delay = 0,
  className = "",
}: {
  label: string;
  hint?: string;
  value: string;
  hero?: boolean;
  detail?: ReactNode;
  plot?: ReactNode;
  href?: string;
  linkLabel?: string;
  delay?: number;
  className?: string;
}) {
  return (
    <div className={`vx-tile vx-spot vx-rise min-w-0 ${hero ? "vx-tile-hero" : ""} ${className}`} style={{ "--d": `${delay}ms` } as CSSProperties}>
      <dt className="flex items-baseline justify-between gap-2 text-xs font-medium text-mist-400">
        <span>{label}</span>
        {hint && <span className="truncate text-[11px] font-normal text-mist-500">{hint}</span>}
      </dt>
      <dd
        className={
          hero
            ? "mt-3 text-[3.25rem] font-semibold leading-none tracking-[-0.03em] text-ink"
            : "mt-3 text-[1.75rem] font-semibold leading-tight tracking-[-0.02em] text-ink"
        }
      >
        <RollingNumber value={value} delay={delay + 150} />
      </dd>
      {/* With a stretched link, these rows sit above its overlay: titles stay readable, text selectable. */}
      {plot && <dd className={`mt-3 ${href ? "relative z-[2]" : ""}`}>{plot}</dd>}
      {detail && (
        // With a stretched link, only the row's content sits above the link (w-fit), so the
        // empty space beside it still opens the link.
        <dd className={`mt-2.5 flex min-w-0 items-center gap-2 text-xs text-mist-400 ${href ? "relative z-[2] w-fit max-w-full" : ""}`}>{detail}</dd>
      )}
      {href && (
        <dd className="mt-3 text-xs">
          <Link href={href} className="vx-stretched inline-flex items-center gap-1 font-medium text-accent hover:text-ink">
            {linkLabel ?? "Open"} <span aria-hidden="true">→</span>
          </Link>
        </dd>
      )}
    </div>
  );
}

/** A ratio against its whole: the fill and the track are two steps of the accent. */
export function Meter({ value, max, label, delay = 0 }: { value: number; max: number; label: string; delay?: number }) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div
      className="vx-meter"
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={max}
      aria-valuenow={value}
      aria-valuetext={`${value} of ${max}`}
    >
      <span className="vx-meter-fill" style={{ width: `${pct}%`, animationDelay: `${delay}ms` }} />
    </div>
  );
}
