"use client";

import { useEffect } from "react";

/**
 * Moves a soft light (and a brighter rim) across whichever `.vx-spot` panel the pointer
 * is over, by setting --spot-x / --spot-y / --spot-o on it. One delegated listener,
 * at most one style write per animation frame. Renders nothing.
 */
export function Spotlight() {
  useEffect(() => {
    if (window.matchMedia("(hover: none)").matches) return;
    let raf = 0;
    let event: PointerEvent | null = null;
    let lit: HTMLElement | null = null;

    const apply = () => {
      raf = 0;
      if (!event) return;
      const target = event.target instanceof Element ? (event.target.closest(".vx-spot") as HTMLElement | null) : null;
      if (lit && lit !== target) lit.style.removeProperty("--spot-o");
      if (target) {
        const r = target.getBoundingClientRect();
        target.style.setProperty("--spot-x", `${(event.clientX - r.left).toFixed(0)}px`);
        target.style.setProperty("--spot-y", `${(event.clientY - r.top).toFixed(0)}px`);
        target.style.setProperty("--spot-o", "1");
      }
      lit = target;
    };
    const onMove = (e: PointerEvent) => {
      event = e;
      if (!raf) raf = requestAnimationFrame(apply);
    };
    const onLeave = () => {
      lit?.style.removeProperty("--spot-o");
      lit = null;
    };

    window.addEventListener("pointermove", onMove, { passive: true });
    document.documentElement.addEventListener("pointerleave", onLeave);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("pointermove", onMove);
      document.documentElement.removeEventListener("pointerleave", onLeave);
    };
  }, []);
  return null;
}
