"use client";
/**
 * Trend of up to 12 points with a readout.
 *
 * Pointer: the whole plot is the hit area and the nearest point to the cursor is read out.
 * The readout stays while the pointer moves down onto it (WCAG 1.4.13), and clears when
 * the pointer leaves both. A point picked with the keys stays until focus leaves or Escape.
 * Keyboard and screen readers: a slider with one stop per scan. ← and → move between
 * points, Home and End jump, Escape clears; the slider's value text is the full readout.
 * The readout has its own row under the plot, so it never covers other content.
 */
import { useEffect, useId, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { shortId } from "@/lib/dashboard";

export interface SparkPoint {
  id: string;
  startedAt: string;
  value: number;
}

const WHEN = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});

function when(iso: string): string {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? `${WHEN.format(t)} UTC` : "unknown time";
}

// viewBox units: the x of point i is also its left offset in percent.
const W = 100;
const H = 32;
const P = 3;

export function Sparkline({ points, unit, label }: { points: SparkPoint[]; unit: string; label: string }) {
  const [active, setActive] = useState<number | null>(null);
  // Whether the keys (not the pointer) picked the point: the pointer leaving clears only its own pick.
  const byKeys = useRef(false);
  // Whether the pointer is over the plot or the readout: a blur then keeps a pointer pick.
  const inside = useRef(false);
  const helpId = useId();
  const n = points.length;

  // Escape also clears a point picked with the pointer.
  useEffect(() => {
    if (active === null) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") setActive(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active]);

  if (n < 2) return null;
  // The same instance can receive fewer points (e.g. a cached page restored on Back while a
  // point is selected): never render with an index the current data does not have.
  const sel = active !== null && active < n ? active : null;
  const max = Math.max(1, ...points.map((p) => p.value));
  const x = (i: number) => P + (i / (n - 1)) * (W - 2 * P);
  const y = (v: number) => H - P - (v / max) * (H - 2 * P);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(2)},${y(p.value).toFixed(2)}`).join(" ");
  const area = `${line} L${x(n - 1).toFixed(2)},${H - P} L${x(0).toFixed(2)},${H - P} Z`;

  const nearest = (e: PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const pct = r.width > 0 ? ((e.clientX - r.left) / r.width) * W : W;
    return Math.max(0, Math.min(n - 1, Math.round(((pct - P) / (W - 2 * P)) * (n - 1))));
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    // Leave browser shortcuts alone (Alt+← is Back, Ctrl+Home is the top of the page).
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const cur = sel ?? n - 1;
    let next: number | null;
    if (e.key === "ArrowLeft" || e.key === "ArrowDown") next = Math.max(0, cur - 1);
    else if (e.key === "ArrowRight" || e.key === "ArrowUp") next = Math.min(n - 1, cur + 1);
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = n - 1;
    else if (e.key === "Escape") next = null;
    else return;
    e.preventDefault();
    byKeys.current = true;
    setActive(next);
  };

  const pick = (e: PointerEvent<HTMLDivElement>) => {
    byKeys.current = false;
    setActive(nearest(e));
  };

  const dot = (i: number) => ({ left: `${x(i)}%`, top: `${(y(points[i].value) / H) * 100}%` });
  const shown = sel === null ? null : points[sel];
  // The slider always has a value: the picked scan, or the newest when none is picked.
  const at = sel ?? n - 1;
  const valueText = `${points[at].value} ${unit}, ${when(points[at].startedAt)}, scan ${shortId(points[at].id)} (${at + 1} of ${n})`;

  return (
    <div
      onPointerEnter={() => (inside.current = true)}
      onPointerLeave={(e) => {
        inside.current = false;
        if (e.pointerType !== "touch" && !byKeys.current) setActive(null);
      }}
    >
      <div
        className="vx-spark"
        tabIndex={0}
        role="slider"
        aria-label={`${label}, last ${n} completed scans`}
        aria-orientation="horizontal"
        aria-valuemin={1}
        aria-valuemax={n}
        aria-valuenow={at + 1}
        aria-valuetext={valueText}
        aria-describedby={helpId}
        onPointerDown={pick}
        onPointerMove={pick}
        // A touch that turns into a page scroll drops its pick (a tap keeps it).
        onPointerCancel={(e) => {
          if (e.pointerType === "touch" && !byKeys.current) setActive(null);
        }}
        onFocus={(e) => {
          if (!e.currentTarget.matches(":focus-visible")) return;
          byKeys.current = true;
          setActive(n - 1);
        }}
        onBlur={() => {
          // Clicking the readout moves focus away; keep a pointer pick while the pointer is there.
          if (!byKeys.current && inside.current) return;
          byKeys.current = false;
          setActive(null);
        }}
        onKeyDown={onKeyDown}
      >
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="absolute inset-0 h-full w-full overflow-visible" aria-hidden="true">
          <path d={area} className="fill-accent/10" />
          <path
            d={line}
            fill="none"
            className="stroke-mist-500"
            strokeWidth={2}
            strokeLinejoin="round"
            strokeLinecap="round"
            vectorEffect="non-scaling-stroke"
          />
        </svg>
        {sel !== null && <span className="vx-spark-cross" style={{ left: `${x(sel)}%` }} aria-hidden="true" />}
        <span className="vx-spark-dot" style={dot(n - 1)} aria-hidden="true" />
        {sel !== null && sel !== n - 1 && <span className="vx-spark-dot is-active" style={dot(sel)} aria-hidden="true" />}
      </div>
      {/* Visual readout only: screen readers get the same text as the slider's value. */}
      <p className="vx-spark-readout" aria-hidden="true">
        {shown && (
          <>
            <strong>{shown.value}</strong> {unit} · {when(shown.startedAt)} · <span className="font-mono">{shortId(shown.id)}</span>
          </>
        )}
      </p>
      <span id={helpId} className="sr-only">
        Oldest to newest: {points.map((p) => p.value).join(", ")}. Arrow keys move between scans.
      </span>
    </div>
  );
}
