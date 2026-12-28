"use client";

import { useEffect, useRef } from "react";
import type { NeuralMood, NeuralSignal, SceneController } from "./scene";

const DEFAULT_LABELS = ["Discover", "Reason", "Verify"];

/** Lets the sign-in form nudge the scene: typing fires synapses, signing in charges the brain. */
export function signalNeural(signal: NeuralSignal): void {
  window.dispatchEvent(new CustomEvent<NeuralSignal>("vx-neural", { detail: signal }));
}

interface Props {
  /** "login" (default): fills its positioned parent. "dashboard": fixed page backdrop. */
  variant?: "login" | "dashboard";
  /** Dashboard: id of the element the brain is drawn into. */
  anchorId?: string;
  mood?: NeuralMood;
  labels?: string[];
}

export default function NeuralScene({ variant = "login", anchorId, mood = "calm", labels = DEFAULT_LABELS }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const labelRefs = useRef<HTMLSpanElement[]>([]);
  const you = useRef<HTMLSpanElement>(null);
  const controller = useRef<SceneController | null>(null);
  const moodRef = useRef(mood);

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    let cancelled = false;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // three.js loads only where a scene is shown, after first paint.
    import("./scene")
      .then(({ startScene }) => {
        if (cancelled) return;
        try {
          controller.current = startScene({
            host: el,
            labels: labelRefs.current,
            you: you.current,
            reducedMotion,
            variant,
            anchor: anchorId ? document.getElementById(anchorId) : null,
            mood: moodRef.current,
          });
          el.dataset.ready = "true";
        } catch {
          // No WebGL: the CSS backdrop behind the canvas stays as the background.
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      controller.current?.stop();
      controller.current = null;
    };
  }, [variant, anchorId]);

  // Backend state changes (e.g. after a refresh) retint the running scene without restarting it.
  useEffect(() => {
    moodRef.current = mood;
    controller.current?.setMood(mood);
  }, [mood]);

  return (
    <div
      ref={host}
      className={variant === "dashboard" ? "vx-scene vx-scene-fixed" : "vx-scene absolute inset-0"}
      aria-hidden="true"
    >
      {labels.map((label, i) => (
        <span
          key={label}
          ref={(node) => {
            if (node) labelRefs.current[i] = node;
          }}
          className="vx-pill"
        >
          {label}
        </span>
      ))}
      {variant === "login" && (
        <span ref={you} className="vx-you">
          You
        </span>
      )}
    </div>
  );
}
