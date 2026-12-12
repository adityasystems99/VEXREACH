"use client";

import { useReducedMotion } from "framer-motion";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useCallback, useEffect, useRef, useState } from "react";
import { DandelionScene } from "@/components/experience/DandelionScene";
import { FinalInvitation } from "@/components/experience/FinalInvitation";
import { FlowerTransformation } from "@/components/experience/FlowerTransformation";
import { IrisScene } from "@/components/experience/IrisScene";
import { KeyholeScene } from "@/components/experience/KeyholeScene";
import { NightFieldScene } from "@/components/experience/NightFieldScene";
import { SeedDispersal } from "@/components/experience/SeedDispersal";
import { EditorialHeading } from "@/components/typography/EditorialHeading";
import { LoadingExperience } from "@/components/ui/LoadingExperience";
import { Navigation } from "@/components/ui/Navigation";
import { ANIMATION_SETTINGS } from "@/config/animation-settings";
import { SCENE_COPY } from "@/config/copy";
import { SCENES, type SceneDefinition } from "@/config/scenes";
import { CameraController } from "./CameraController";
import { ParticleField } from "./ParticleField";
import { SceneTimeline } from "./SceneTimeline";

gsap.registerPlugin(ScrollTrigger);

/**
 * Coordinates the single long continuous camera move across all six scenes cleanly.
 * Automatically degrades into calm accessible static editorial sections when reduced motion is enabled.
 */
export function ScrollController() {
  const prefersReduced = useReducedMotion();
  const [activeSceneIndex, setActiveSceneIndex] = useState(0);
  const [scrollProgress, setScrollProgress] = useState(0);

  const stageTrackRef = useRef<HTMLDivElement | null>(null);
  const keyholeRef = useRef<HTMLDivElement | null>(null);
  const nightFieldRef = useRef<HTMLDivElement | null>(null);
  const fireRef = useRef<HTMLDivElement | null>(null);
  const cameraRef = useRef<HTMLDivElement | null>(null);
  const dandelionSvgRef = useRef<SVGSVGElement | null>(null);
  const swayRef = useRef<SVGGElement | null>(null);
  const headTurnRef = useRef<SVGGElement | null>(null);
  const headRingRef = useRef<SVGGElement | null>(null);
  const coreGlowRef = useRef<SVGCircleElement | null>(null);
  const flowerGroupRef = useRef<SVGGElement | null>(null);
  const irisGroupRef = useRef<SVGGElement | null>(null);
  const apertureRingRef = useRef<SVGGElement | null>(null);

  const seedRefs = useRef<(SVGGElement | null)[]>([]);
  const petalRefs = useRef<(SVGGElement | null)[]>([]);
  const readingRefs = useRef<(SVGGElement | null)[]>([]);
  const copyRefs = useRef<(HTMLDivElement | null)[]>([]);

  const setSeedRef = useCallback(
    (index: number) => (el: SVGGElement | null) => {
      seedRefs.current[index] = el;
    },
    []
  );
  const setPetalRef = useCallback(
    (index: number) => (el: SVGGElement | null) => {
      petalRefs.current[index] = el;
    },
    []
  );
  const setReadingRef = useCallback(
    (index: number) => (el: SVGGElement | null) => {
      readingRefs.current[index] = el;
    },
    []
  );
  const setCopyRef = useCallback(
    (index: number) => (el: HTMLDivElement | null) => {
      copyRefs.current[index] = el;
    },
    []
  );

  const handleSelectScene = useCallback(
    (scene: SceneDefinition) => {
      if (prefersReduced) {
        const el = document.getElementById(`reduced-scene-${scene.id}`);
        el?.scrollIntoView({ behavior: "auto", block: "start" });
        setActiveSceneIndex(scene.index);
        return;
      }
      const track = stageTrackRef.current;
      if (!track) return;
      const scrollable = Math.max(1, track.offsetHeight - window.innerHeight);
      const top = track.offsetTop + scene.anchor * scrollable;
      window.scrollTo({ top, behavior: "smooth" });
    },
    [prefersReduced]
  );

  useEffect(() => {
    if (prefersReduced) return;
    const track = stageTrackRef.current;
    if (!track) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: {
          trigger: track,
          start: "top top",
          end: "bottom bottom",
          scrub: ANIMATION_SETTINGS.scrollScrubSeconds,
          invalidateOnRefresh: true,
          onUpdate: (self) => {
            const p = self.progress;
            setScrollProgress(p);
            const idx = SCENES.findIndex((s) => p >= s.start && p <= s.end);
            setActiveSceneIndex(idx >= 0 ? idx : SCENES.length - 1);
          },
        },
      });

      // Establish exact normalized [0..100] master timeline duration
      tl.set({}, {}, 100);

      // SCENE 1 (0..16): Keyhole aperture opens onto night field & stem
      if (keyholeRef.current) {
        tl.fromTo(
          keyholeRef.current,
          { scale: 1, opacity: 1 },
          { scale: 5.8, opacity: 0, duration: 16, ease: "power2.inOut" },
          0
        );
      }
      if (cameraRef.current) {
        tl.fromTo(
          cameraRef.current,
          { scale: 0.9, y: 0 },
          { scale: 1.0, y: 12, duration: 16, ease: "power1.out" },
          0
        );
      }

      // SCENE 2 (16..34): Full plant gently sways once while fire front creeps across horizon
      if (swayRef.current) {
        tl.to(swayRef.current, { rotation: 3.8, duration: 7, ease: "sine.inOut" }, 16)
          .to(swayRef.current, { rotation: -2.2, duration: 7, ease: "sine.inOut" }, 23)
          .to(swayRef.current, { rotation: 0, duration: 5, ease: "sine.out" }, 30);
      }
      if (fireRef.current) {
        tl.fromTo(
          fireRef.current,
          { opacity: 0.08, xPercent: 18 },
          { opacity: 0.85, xPercent: -6, duration: 18 },
          16
        ).to(
          fireRef.current,
          { opacity: 0.48, xPercent: -24, duration: 24 },
          34
        );
      }

      // SCENE 3 (34..56): Camera moves inward, dandelion turns and scatters seeds along distinct paths
      if (cameraRef.current) {
        tl.to(cameraRef.current, { scale: 1.18, y: 36, duration: 22, ease: "power1.inOut" }, 34);
      }
      if (headTurnRef.current) {
        tl.to(headTurnRef.current, { rotation: 26, duration: 20, ease: "sine.inOut" }, 34);
      }
      if (headRingRef.current) {
        tl.to(headRingRef.current, { rotation: 16, duration: 20, ease: "sine.inOut" }, 34);
      }

      seedRefs.current.forEach((el) => {
        if (!el) return;
        const dx = Number(el.dataset.driftX || "180");
        const dy = Number(el.dataset.driftY || "-160");
        const spin = Number(el.dataset.spin || "90");
        const delayFrac = Number(el.dataset.delay || "0");
        const startAt = 35 + delayFrac * 10;

        tl.to(
          el,
          {
            x: dx,
            y: dy,
            rotation: spin,
            opacity: 0,
            duration: 18,
            ease: "power1.out",
          },
          startAt
        );
      });

      // SCENE 4 (56..75): Where the core was, the luminous flower opens petal by petal
      if (cameraRef.current) {
        tl.to(cameraRef.current, { scale: 1.32, y: 48, duration: 18, ease: "sine.inOut" }, 56);
      }
      if (coreGlowRef.current) {
        tl.to(coreGlowRef.current, { opacity: 0.98, scale: 1.25, duration: 15 }, 56);
      }
      if (flowerGroupRef.current) {
        tl.fromTo(
          flowerGroupRef.current,
          { opacity: 0, scale: 0.35, rotation: -12 },
          { opacity: 1, scale: 1.04, rotation: 0, duration: 16, ease: "power2.out" },
          56
        );
      }
      petalRefs.current.forEach((petal, idx) => {
        if (!petal) return;
        const isInner = petal.dataset.inner === "1";
        tl.fromTo(
          petal,
          { scaleY: 0.2, scaleX: 0.35, opacity: 0.2 },
          {
            scaleY: 1,
            scaleX: 1,
            opacity: 1,
            duration: 12,
            ease: "power2.out",
          },
          57 + (isInner ? 3 : 0) + (idx % 4) * 0.7
        );
      });

      // SCENE 5 (75..90): Flower shifts into the iris in darkness while readings drift outward
      if (cameraRef.current) {
        tl.to(cameraRef.current, { scale: 1.16, y: 20, duration: 14, ease: "sine.inOut" }, 75);
      }
      if (flowerGroupRef.current) {
        tl.to(flowerGroupRef.current, { opacity: 0.08, scale: 1.24, duration: 10 }, 75);
      }
      if (irisGroupRef.current) {
        tl.fromTo(
          irisGroupRef.current,
          { opacity: 0, scale: 0.55 },
          { opacity: 1, scale: 1, duration: 11, ease: "power2.out" },
          75
        );
      }
      if (apertureRingRef.current) {
        tl.to(apertureRingRef.current, { rotation: 54, duration: 16, ease: "sine.inOut" }, 75);
      }
      readingRefs.current.forEach((el, idx) => {
        if (!el) return;
        const sx = Number(el.dataset.startX || "60");
        const sy = Number(el.dataset.startY || "-60");
        const tx = Number(el.dataset.targetX || "200");
        const ty = Number(el.dataset.targetY || "-200");
        const t0 = 76 + (idx % 5) * 0.9;
        tl.fromTo(
          el,
          { x: sx, y: sy, opacity: 0 },
          { x: tx, y: ty, opacity: 0.92, duration: 9, ease: "power1.out" },
          t0
        ).to(el, { opacity: 0.15, duration: 5 }, t0 + 9);
      });

      // SCENE 6 (90..100): Camera settles; dark silence & quiet invitation
      if (cameraRef.current) {
        tl.to(cameraRef.current, { scale: 0.98, y: 0, duration: 10, ease: "power2.out" }, 90);
      }
      if (irisGroupRef.current) {
        tl.to(irisGroupRef.current, { opacity: 0.24, scale: 0.9, duration: 9 }, 90);
      }
      if (fireRef.current) {
        tl.to(fireRef.current, { opacity: 0.12, duration: 9 }, 90);
      }

      // Synchronized copy transitions over the exact same scroll span
      const copyWindows: readonly [number, number, number, number][] = [
        [0, 0, 12, 16],     // Scene 1
        [15, 18, 31, 34],   // Scene 2
        [34, 37, 52, 56],   // Scene 3
        [56, 59, 71, 75],   // Scene 4
        [75, 78, 87, 90],   // Scene 5
        [90, 93, 100, 100], // Scene 6 holds cleanly through end
      ];

      copyRefs.current.forEach((el, idx) => {
        if (!el) return;
        const [fadeInStart, holdStart, fadeOutStart, fadeOutEnd] = copyWindows[idx];
        if (idx === 0) {
          tl.fromTo(
            el,
            { opacity: 1, y: 0 },
            { opacity: 0, y: -18, duration: fadeOutEnd - fadeOutStart },
            fadeOutStart
          );
        } else if (idx === 5) {
          tl.fromTo(
            el,
            { opacity: 0, y: 22 },
            { opacity: 1, y: 0, duration: holdStart - fadeInStart, ease: "power2.out" },
            fadeInStart
          );
        } else {
          tl.fromTo(
            el,
            { opacity: 0, y: 20 },
            { opacity: 1, y: 0, duration: holdStart - fadeInStart, ease: "power2.out" },
            fadeInStart
          ).to(
            el,
            { opacity: 0, y: -18, duration: fadeOutEnd - fadeOutStart, ease: "power1.in" },
            fadeOutStart
          );
        }
      });
    }, track);

    return () => ctx.revert();
  }, [prefersReduced]);

  // Accessible calm static sequence fallback for users with prefers-reduced-motion: reduce
  if (prefersReduced) {
    return (
      <div className="relative min-h-screen bg-obsidian text-ivory">
        <Navigation
          activeScene={SCENES[activeSceneIndex]}
          scenes={SCENES}
          onSelectScene={handleSelectScene}
        />
        <ParticleField />
        <main className="relative z-10 mx-auto max-w-5xl px-6 pb-24 pt-28 space-y-24">
          <div className="border-b border-white/10 pb-6 text-xs uppercase tracking-[0.22em] text-ambercore-300/80">
            Reduced-motion mode active · Static narrative sequence
          </div>

          {SCENES.slice(0, 5).map((scene) => (
            <section
              key={scene.id}
              id={`reduced-scene-${scene.id}`}
              className="grid grid-cols-1 items-center gap-10 border-b border-white/10 pb-20 md:grid-cols-12"
            >
              <div className="md:col-span-7">
                <EditorialHeading copy={SCENE_COPY[scene.id]} align="left" />
              </div>
              <div className="flex justify-center md:col-span-5 opacity-85">
                <div className="h-44 w-44 rounded-full border border-ambercore-300/20 bg-midnight-950/60 flex items-center justify-center">
                  <span className="font-serif text-4xl text-ambercore-200/80">
                    {scene.numeral}
                  </span>
                </div>
              </div>
            </section>
          ))}

          <section id="reduced-scene-first-hop" className="pt-8">
            <FinalInvitation visible={true} />
          </section>
        </main>
      </div>
    );
  }

  return (
    <div className="relative bg-obsidian text-ivory">
      <LoadingExperience />
      <Navigation
        activeScene={SCENES[activeSceneIndex]}
        scrollProgress={scrollProgress}
        scenes={SCENES}
        onSelectScene={handleSelectScene}
      />

      <ParticleField />

      {/* Continuous Scroll Track defining natural scroll height without hijacking native scroll */}
      <div
        ref={stageTrackRef}
        style={{ height: `${ANIMATION_SETTINGS.scrollStageHeightVh}vh` }}
        className="relative w-full"
      >
        <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-[5] film-vignette" />
        <NightFieldScene ref={nightFieldRef} fireRef={fireRef} />

        <CameraController ref={cameraRef}>
          <DandelionScene
            ref={dandelionSvgRef}
            swayRef={swayRef}
            headTurnRef={headTurnRef}
            coreGlowRef={coreGlowRef}
          >
            <SeedDispersal setSeedRef={setSeedRef} headRingRef={headRingRef} />
            <FlowerTransformation
              flowerGroupRef={flowerGroupRef}
              setPetalRef={setPetalRef}
            />
            <IrisScene
              irisGroupRef={irisGroupRef}
              apertureRingRef={apertureRingRef}
              setReadingRef={setReadingRef}
            />
          </DandelionScene>
        </CameraController>

        <KeyholeScene ref={keyholeRef} />

        <SceneTimeline
          setCopyRef={setCopyRef}
          activeSceneIndex={activeSceneIndex}
          onSelectScene={handleSelectScene}
        />
      </div>
    </div>
  );
}
