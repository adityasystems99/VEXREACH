"use client";

import { useEffect, useRef } from "react";
import type { NeuralSignal } from "./neural/scene";

const LABELS = ["Discover", "Reason", "Verify"];

/** Lets the form nudge the scene: typing fires synapses, signing in charges the brain. */
export function signalNeural(signal: NeuralSignal): void {
  window.dispatchEvent(new CustomEvent<NeuralSignal>("vx-neural", { detail: signal }));
}

export default function NeuralScene() {
  const host = useRef<HTMLDivElement>(null);
  const labels = useRef<HTMLSpanElement[]>([]);
  const you = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    let stop: (() => void) | undefined;
    let cancelled = false;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // three.js loads only on this page, after first paint.
    import("./neural/scene")
      .then(({ startScene }) => {
        if (cancelled) return;
        try {
          stop = startScene({ host: el, labels: labels.current, you: you.current, reducedMotion });
          el.dataset.ready = "true";
        } catch {
          // No WebGL: the CSS backdrop behind the canvas stays as the background.
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      stop?.();
    };
  }, []);

  return (
    <div ref={host} className="vx-scene absolute inset-0" aria-hidden="true">
      {LABELS.map((label, i) => (
        <span
          key={label}
          ref={(node) => {
            if (node) labels.current[i] = node;
          }}
          className="vx-pill"
        >
          {label}
        </span>
      ))}
      <span ref={you} className="vx-you">
        You
      </span>
    </div>
  );
}
