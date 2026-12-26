"use client";

import { ArrowDown } from "lucide-react";
import { EditorialHeading } from "@/components/typography/EditorialHeading";
import { FinalInvitation } from "@/components/experience/FinalInvitation";
import { SCENE_COPY, SITE_CONFIG } from "@/config/copy";
import { SCENES, type SceneDefinition } from "@/config/scenes";

interface SceneTimelineProps {
  setCopyRef: (index: number) => (el: HTMLDivElement | null) => void;
  activeSceneIndex: number;
  onSelectScene: (scene: SceneDefinition) => void;
}

/**
 * Renders the six synchronized editorial copy screens layered seamlessly across the same scroll stage,
 * plus the subtle right-hand scene rail for direct keyboard/pointer navigation.
 */
export function SceneTimeline({
  setCopyRef,
  activeSceneIndex,
  onSelectScene,
}: SceneTimelineProps) {
  return (
    <div className="pointer-events-none fixed inset-0 z-30 flex items-center justify-center">
      {/* Bottom contrast gradient so serif editorial lines remain crisp over luminous SVG shapes */}
      <div
        aria-hidden="true"
        className="absolute inset-x-0 bottom-0 h-[55%] bg-gradient-to-t from-obsidian/90 via-obsidian/45 to-transparent lg:hidden"
      />
      <div
        aria-hidden="true"
        className="hidden lg:block absolute inset-y-0 left-0 w-[52%] bg-gradient-to-r from-obsidian/85 via-obsidian/35 to-transparent"
      />

      {/* Scenes 1–5 editorial screens (left-anchored on wide screens, lower-band on small screens) */}
      {SCENES.slice(0, 5).map((scene, idx) => (
        <section
          key={scene.id}
          ref={setCopyRef(idx)}
          aria-label={`${scene.numeral}. ${scene.title}`}
          aria-hidden={activeSceneIndex !== idx}
          className="absolute inset-0 mx-auto flex max-w-7xl items-end px-6 pb-16 sm:px-10 sm:pb-20 lg:items-center lg:pb-0 will-change-transform"
          style={{
            opacity: idx === 0 ? 1 : 0,
            pointerEvents: activeSceneIndex === idx ? "auto" : "none",
          }}
        >
          <EditorialHeading copy={SCENE_COPY[scene.id]} align="left" />
        </section>
      ))}

      {/* Scene 6 — Final quiet invitation centered in the full frame */}
      <section
        ref={setCopyRef(5)}
        aria-label="VI. Become the First Hop"
        aria-hidden={activeSceneIndex !== 5}
        className="absolute inset-0 flex items-center justify-center px-6 py-20 will-change-transform"
        style={{
          opacity: 0,
          pointerEvents: activeSceneIndex === 5 ? "auto" : "none",
        }}
      >
        <FinalInvitation visible={activeSceneIndex === 5} />
      </section>

      {/* Initial quiet scroll prompt during Scene 1 */}
      <div
        aria-hidden={activeSceneIndex !== 0}
        className={`absolute bottom-7 left-1/2 -translate-x-1/2 flex flex-col items-center gap-2 transition-opacity duration-500 ${
          activeSceneIndex === 0 ? "opacity-80" : "opacity-0"
        }`}
      >
        <span className="text-[10px] uppercase tracking-[0.28em] text-ambercore-200/80">
          {SITE_CONFIG.scrollPrompt}
        </span>
        <ArrowDown className="h-3.5 w-3.5 animate-bounce text-ambercore-300/80" />
      </div>

      {/* Subtle right-hand Scene Rail on desktop/tablet */}
      <nav
        aria-label="Scene Chapters"
        className="pointer-events-auto hidden md:flex fixed right-6 top-1/2 -translate-y-1/2 flex-col items-end gap-3.5"
      >
        {SCENES.map((scene, idx) => {
          const isActive = activeSceneIndex === idx;
          return (
            <button
              key={scene.id}
              type="button"
              onClick={() => onSelectScene(scene)}
              aria-current={isActive ? "step" : undefined}
              aria-label={`Jump to Scene ${scene.numeral}: ${scene.title}`}
              className="group flex items-center gap-3 text-right"
            >
              <span
                className={`text-[10px] uppercase tracking-[0.22em] transition-all duration-300 ${
                  isActive
                    ? "opacity-100 text-ambercore-200"
                    : "opacity-0 group-hover:opacity-75 text-slate-300"
                }`}
              >
                {scene.title}
              </span>
              <span
                className={`block h-[1.5px] transition-all duration-300 ${
                  isActive
                    ? "w-7 bg-ambercore-300 shadow-[0_0_8px_rgba(247,207,134,0.8)]"
                    : "w-3 bg-white/25 group-hover:w-5 group-hover:bg-white/60"
                }`}
              />
            </button>
          );
        })}
      </nav>
    </div>
  );
}
