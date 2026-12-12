"use client";

import { forwardRef } from "react";

interface CameraControllerProps {
  children: React.ReactNode;
}

/**
 * Full-viewport GPU-transformed camera layer holding the continuous botanical narrative.
 */
export const CameraController = forwardRef<HTMLDivElement, CameraControllerProps>(
  function CameraController({ children }, ref) {
    return (
      <div className="pointer-events-none fixed inset-0 z-10 flex items-center justify-center overflow-hidden">
        <div
          ref={ref}
          className="relative flex h-full w-full items-center justify-center will-change-transform"
          style={{ transform: "scale(0.92) translate3d(0, 0, 0)" }}
        >
          {children}
        </div>
      </div>
    );
  }
);
