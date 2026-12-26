"use client";

import { useEffect, useRef, type ReactNode } from "react";

/** Glass card that leans toward the pointer, with a light spot that follows it. */
export default function TiltCard({ children, className = "" }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let tx = 0;
    let ty = 0;
    let x = 0;
    let y = 0;
    let raf = 0;
    const onMove = (e: PointerEvent) => {
      tx = (e.clientX / window.innerWidth) * 2 - 1;
      ty = (e.clientY / window.innerHeight) * 2 - 1;
    };
    const loop = () => {
      x += (tx - x) * 0.07;
      y += (ty - y) * 0.07;
      el.style.transform = `perspective(1400px) rotateY(${(x * 4).toFixed(2)}deg) rotateX(${(-y * 3).toFixed(2)}deg) translate3d(${(-x * 6).toFixed(1)}px, ${(-y * 4).toFixed(1)}px, 0)`;
      el.style.setProperty("--gx", `${(50 + x * 35).toFixed(1)}%`);
      el.style.setProperty("--gy", `${(40 + y * 35).toFixed(1)}%`);
      raf = requestAnimationFrame(loop);
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    raf = requestAnimationFrame(loop);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("pointermove", onMove);
    };
  }, []);

  return (
    <div ref={ref} className={`vx-tilt ${className}`}>
      {children}
    </div>
  );
}
