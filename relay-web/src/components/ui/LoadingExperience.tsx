"use client";

import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { useEffect, useState } from "react";
import { SignatureS } from "@/components/typography/SignatureS";

/**
 * Brief non-blocking entrance dissolve establishing the keyhole tone without hijacking scroll.
 */
export function LoadingExperience() {
  const prefersReduced = useReducedMotion();
  const [visible, setVisible] = useState(!prefersReduced);

  useEffect(() => {
    if (prefersReduced) {
      setVisible(false);
      return;
    }
    const timer = window.setTimeout(() => setVisible(false), 550);
    return () => window.clearTimeout(timer);
  }, [prefersReduced]);

  return (
    <AnimatePresence>
      {visible && (
        <motion.div
          aria-hidden="true"
          initial={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
          className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-obsidian"
        >
          <div className="flex flex-col items-center gap-3">
            <SignatureS variant="mark" className="h-10 w-8" />
            <span className="text-[10px] uppercase tracking-[0.35em] text-ambercore-300/60">
              Aperture Opening
            </span>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
