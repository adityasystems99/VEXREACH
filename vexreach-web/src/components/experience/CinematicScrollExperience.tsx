"use client";

import { useReducedMotion } from "framer-motion";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { AlertTriangle, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { VEX_SCENES, type VexScene } from "@/config/scenes";

gsap.registerPlugin(ScrollTrigger);

/**
 * Six-Scene coordinated scroll choreography driving one evolving dependency -> call-graph -> evidence -> upgrade -> drift topology.
 */
export function CinematicScrollExperience() {
  const prefersReduced = useReducedMotion();
  const [activeIdx, setActiveIdx] = useState(0);

  const trackRef = useRef<HTMLDivElement | null>(null);
  const progressBarRef = useRef<HTMLDivElement | null>(null);
  const copyRefs = useRef<(HTMLDivElement | null)[]>([]);

  // Graph SVG stage layer refs
  const discoveryPulseRef = useRef<SVGGElement | null>(null);
  const depGraphEdgesRef = useRef<SVGGElement | null>(null);
  const depNodesRef = useRef<SVGGElement | null>(null);
  const attackPathTraceRef = useRef<SVGPathElement | null>(null);
  const attackPacketRef = useRef<SVGCircleElement | null>(null);
  const evidenceRingRef = useRef<SVGGElement | null>(null);
  const whatIfOldEdgeRef = useRef<SVGLineElement | null>(null);
  const whatIfNewEdgeRef = useRef<SVGLineElement | null>(null);
  const whatIfNewBadgeRef = useRef<SVGGElement | null>(null);
  const continuousWaveRef = useRef<SVGGElement | null>(null);
  const chapterRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const setCopyRef = useCallback(
    (index: number) => (el: HTMLDivElement | null) => {
      copyRefs.current[index] = el;
    },
    []
  );

  const jumpToScene = useCallback(
    (scene: VexScene) => {
      setActiveIdx(scene.index);
      if (prefersReduced) return;
      const track = trackRef.current;
      if (!track) return;
      const scrollable = Math.max(1, track.offsetHeight - window.innerHeight);
      window.scrollTo({
        top: track.offsetTop + scene.anchor * scrollable,
        behavior: "smooth",
      });
    },
    [prefersReduced]
  );

  useEffect(() => {
    if (prefersReduced) return;
    const track = trackRef.current;
    if (!track) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: {
          trigger: track,
          start: "top top",
          end: "bottom bottom",
          scrub: 0.6,
          invalidateOnRefresh: true,
          onUpdate: (self) => {
            const p = self.progress;
            if (progressBarRef.current) {
              progressBarRef.current.style.transform = `scaleX(${Math.max(0.03, p)})`;
            }
            const band = Math.min(
              VEX_SCENES.length - 1,
              Math.max(0, Math.floor(p * VEX_SCENES.length))
            );
            setActiveIdx(band);
          },
        },
      });

      tl.set({}, {}, 100);

      // Scene 1 (0..17): Vulnerability beacon appears in technical dark coordinate frame
      if (discoveryPulseRef.current) {
        tl.fromTo(
          discoveryPulseRef.current,
          { opacity: 0.4, scale: 0.85 },
          { opacity: 1, scale: 1.08, duration: 15 },
          0
        );
      }

      // Scene 2 (17..34): Package dependency graph & nodes materialize
      if (depNodesRef.current) {
        tl.fromTo(depNodesRef.current, { opacity: 0.12 }, { opacity: 1, duration: 12 }, 15);
      }
      if (depGraphEdgesRef.current) {
        tl.fromTo(depGraphEdgesRef.current, { opacity: 0.05 }, { opacity: 1, duration: 14 }, 17);
      }

      // Scene 3 (34..52): Animated signal path illuminates from ingress entry -> vulnerable fn
      if (attackPathTraceRef.current) {
        tl.fromTo(
          attackPathTraceRef.current,
          { strokeDashoffset: 360, opacity: 0.3 },
          { strokeDashoffset: 0, opacity: 1, duration: 16, ease: "power1.inOut" },
          34
        );
      }
      if (attackPacketRef.current) {
        tl.fromTo(
          attackPacketRef.current,
          { opacity: 0, attr: { cx: 110, cy: 135 } },
          { opacity: 1, attr: { cx: 300, cy: 135 }, duration: 8 },
          36
        ).to(
          attackPacketRef.current,
          { attr: { cx: 480, cy: 205 }, duration: 8 },
          44
        );
      }

      // Scene 4 (52..69): Evidence convergence brackets lock around vulnerable function
      if (evidenceRingRef.current) {
        tl.fromTo(
          evidenceRingRef.current,
          { opacity: 0, scale: 0.85 },
          { opacity: 1, scale: 1, duration: 13, ease: "power2.out" },
          52
        );
      }

      // Scene 5 (69..85): Upgrade transforms graph edge & verifies advisory fix + test gate
      if (whatIfOldEdgeRef.current) {
        tl.to(whatIfOldEdgeRef.current, { opacity: 0.14, duration: 10 }, 69);
      }
      if (attackPathTraceRef.current) {
        tl.to(attackPathTraceRef.current, { opacity: 0.15, duration: 10 }, 69);
      }
      if (whatIfNewEdgeRef.current) {
        tl.fromTo(
          whatIfNewEdgeRef.current,
          { strokeDashoffset: 210, opacity: 0 },
          { strokeDashoffset: 0, opacity: 0.95, duration: 12, ease: "power2.out" },
          70
        );
      }
      if (whatIfNewBadgeRef.current) {
        tl.fromTo(
          whatIfNewBadgeRef.current,
          { opacity: 0, y: 12 },
          { opacity: 1, y: 0, duration: 12, ease: "power2.out" },
          71
        );
      }

      // Scene 6 (85..100): Continuous drift signals & OpenVEX statement evolution pulse cleanly
      if (continuousWaveRef.current) {
        tl.fromTo(
          continuousWaveRef.current,
          { opacity: 0, scale: 0.92 },
          { opacity: 1, scale: 1, duration: 12 },
          85
        );
      }

      // Copy overlay cadence inside sticky stage
      const windows: readonly [number, number][] = [
        [0, 16],
        [17, 33],
        [34, 51],
        [52, 68],
        [69, 84],
        [85, 100],
      ];
      copyRefs.current.forEach((el, idx) => {
        if (!el) return;
        const [start, end] = windows[idx];
        if (idx === 0) {
          tl.to(el, { opacity: 0, y: -12, duration: 4 }, end - 3);
        } else if (idx === 5) {
          tl.fromTo(
            el,
            { opacity: 0, y: 14 },
            { opacity: 1, y: 0, duration: 5 },
            start
          );
        } else {
          tl.fromTo(
            el,
            { opacity: 0, y: 14 },
            { opacity: 1, y: 0, duration: 4 },
            start
          ).to(el, { opacity: 0, y: -12, duration: 4 }, end - 3);
        }
      });
    }, track);

    return () => ctx.revert();
  }, [prefersReduced]);

  const activeScene = VEX_SCENES[activeIdx] ?? VEX_SCENES[0];

  // Calm accessible chapter switcher + static graph inspection under prefers-reduced-motion
  if (prefersReduced) {
    return (
      <section
        id="journey"
        aria-label="Six-Scene Investigation (Reduced Motion)"
        className="border-b border-slate-800/80 bg-navy-950/40 py-16"
      >
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="mb-6 font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
            Reduced-Motion Scene Inspector
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {VEX_SCENES.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setActiveIdx(s.index)}
                className={`border px-3 py-2 text-left font-mono text-[11px] transition ${activeIdx === s.index
                    ? "border-signal-blue bg-signal-blue/15 text-signal-ice"
                    : "border-slate-800 bg-graphite text-slate-400"
                  }`}
              >
                <div>{s.code}</div>
                <div className="mt-0.5 text-slate-200">{s.label}</div>
              </button>
            ))}
          </div>

          <div className="mt-8 grid grid-cols-1 gap-8 border border-slate-800 bg-graphite p-6 lg:grid-cols-12">
            <div className="lg:col-span-6">
              <div className="font-mono text-xs text-signal-blue">{activeScene.code}</div>
              <h2 className="mt-2 font-serif text-3xl text-signal-ice">
                {activeScene.headline}
              </h2>
              <p className="mt-4 text-sm leading-relaxed text-slate-300">{activeScene.body}</p>
              <div className="mt-5 inline-flex items-center gap-2 border border-signal-amber/40 bg-signal-amber/10 px-3 py-1 font-mono text-[11px] text-amber-200">
                <AlertTriangle className="h-3.5 w-3.5" />
                <span>{activeScene.securityInvariant}</span>
              </div>
            </div>
            <div className="lg:col-span-6">
              <GraphStageSvg activeIdx={activeIdx} />
            </div>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section id="journey" aria-label="Six-Scene Continuous Investigation">
      <div ref={trackRef} className="relative h-[540vh] w-full bg-graphite">
        <div className="sticky top-16 flex h-[calc(100vh-64px)] flex-col justify-between overflow-hidden border-b border-slate-800/80 tech-grid-bg">
          {/* Thin hairline scroll progress tracker */}
          <div className="h-[2px] w-full bg-slate-800/70">
            <div
              ref={progressBarRef}
              className="h-full origin-left bg-signal-blue will-change-transform"
              style={{ transform: "scaleX(0.03)" }}
            />
          </div>

          <div className="mx-auto grid w-full max-w-7xl flex-1 grid-cols-1 items-center gap-5 px-4 py-4 sm:gap-8 sm:px-6 sm:py-6 lg:grid-cols-12 lg:px-8">
            {/* Left narrative viewport: six turns over the same scroll coordinate */}
            <div className="relative min-h-[188px] sm:min-h-[250px] lg:col-span-5">
              {VEX_SCENES.map((scene, idx) => (
                <div
                  key={scene.id}
                  ref={setCopyRef(idx)}
                  aria-hidden={activeIdx !== idx}
                  className="absolute inset-0 flex flex-col justify-center will-change-transform"
                  style={{ opacity: idx === 0 ? 1 : 0 }}
                >
                  <div className="font-mono text-xs uppercase tracking-[0.2em] text-signal-blue">
                    {scene.code}
                  </div>
                  <h2 className="mt-3 font-serif text-3xl sm:text-4xl lg:text-[2.75rem] leading-[1.08] text-signal-ice">
                    {scene.headline}
                  </h2>
                  <p className="mt-4 max-w-lg text-sm sm:text-base font-light leading-relaxed text-slate-300">
                    {scene.body}
                  </p>
                  <div className="mt-6 inline-flex w-fit items-center gap-2 border border-slate-700 bg-navy-950/90 px-3 py-1.5 font-mono text-[11px] text-amber-200">
                    <ShieldCheck className="h-3.5 w-3.5 text-signal-amber" />
                    <span>{scene.securityInvariant}</span>
                  </div>
                </div>
              ))}
            </div>

            {/* Right stage: Unified living dependency -> attack path -> evidence -> upgrade -> drift SVG */}
            <div className="lg:col-span-7">
              <div className="relative border border-slate-800 bg-navy-950/85 p-3 sm:p-5">
                <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">
                  <span>Graph Telemetry Canvas // {activeScene.label}</span>
                  <span className="text-signal-blue">Stage 0{activeIdx + 1} / 06</span>
                </div>

                <svg
                  viewBox="0 0 600 340"
                  className="h-[27vh] min-h-[190px] sm:h-[34vh] lg:h-[38vh] max-h-[380px] w-full select-none"
                  aria-hidden="true"
                >
                  <defs>
                    <marker
                      id="vex-arrow-blue"
                      viewBox="0 0 10 10"
                      refX="8"
                      refY="5"
                      markerWidth="5"
                      markerHeight="5"
                      orient="auto"
                    >
                      <path d="M 0 1 L 8 5 L 0 9 z" fill="#38BDF8" />
                    </marker>
                  </defs>

                  {/* Coordinate sub-frame */}
                  <rect
                    x="12"
                    y="12"
                    width="576"
                    height="316"
                    fill="none"
                    stroke="rgba(148,163,184,0.12)"
                    strokeWidth="1"
                  />

                  {/* Scene 2+ Base Dependency Edges */}
                  <g ref={depGraphEdgesRef} style={{ opacity: 0.05 }}>
                    <line
                      x1="110"
                      y1="135"
                      x2="300"
                      y2="135"
                      stroke="rgba(148,163,184,0.38)"
                      strokeWidth="1.5"
                    />
                    <line
                      ref={whatIfOldEdgeRef}
                      x1="300"
                      y1="135"
                      x2="480"
                      y2="205"
                      stroke="rgba(239,68,68,0.45)"
                      strokeWidth="1.5"
                      strokeDasharray="4 4"
                    />
                    <line
                      x1="110"
                      y1="245"
                      x2="300"
                      y2="245"
                      stroke="rgba(148,163,184,0.22)"
                      strokeWidth="1.2"
                    />
                    <line
                      x1="300"
                      y1="245"
                      x2="480"
                      y2="205"
                      stroke="rgba(148,163,184,0.2)"
                      strokeWidth="1.2"
                      strokeDasharray="3 4"
                    />
                  </g>

                  {/* Scene 3+ Animated Attack Path Trace */}
                  <path
                    ref={attackPathTraceRef}
                    d="M 110 135 L 300 135 L 480 205"
                    fill="none"
                    stroke="#38BDF8"
                    strokeWidth="2.4"
                    strokeDasharray="360"
                    strokeDashoffset="360"
                    markerEnd="url(#vex-arrow-blue)"
                    style={{ opacity: 0.3 }}
                  />
                  <circle
                    ref={attackPacketRef}
                    cx="110"
                    cy="135"
                    r="5"
                    fill="#F8FAFC"
                    style={{ opacity: 0 }}
                  />

                  {/* Scene 2+ Nodes */}
                  <g ref={depNodesRef} style={{ opacity: 0.12 }}>
                    {/* Entry Node */}
                    <rect
                      x="38"
                      y="112"
                      width="144"
                      height="46"
                      rx="2"
                      fill="#06090F"
                      stroke="#38BDF8"
                      strokeWidth="1.3"
                    />
                    <text x="50" y="131" fill="#38BDF8" fontSize="9" fontFamily="monospace">
                      ENTRY // HTTP
                    </text>
                    <text x="50" y="147" fill="#F8FAFC" fontSize="11" fontFamily="monospace">
                      routes.fetch
                    </text>

                    {/* App Call Node */}
                    <rect
                      x="228"
                      y="112"
                      width="144"
                      height="46"
                      rx="2"
                      fill="#06090F"
                      stroke="rgba(148,163,184,0.55)"
                      strokeWidth="1.2"
                    />
                    <text x="240" y="131" fill="#94A3B8" fontSize="9" fontFamily="monospace">
                      APP CALLER
                    </text>
                    <text x="240" y="147" fill="#F8FAFC" fontSize="11" fontFamily="monospace">
                      client.pull
                    </text>

                    {/* Dormant Dead Node */}
                    <rect
                      x="228"
                      y="224"
                      width="144"
                      height="42"
                      rx="2"
                      fill="#06090F"
                      stroke="rgba(148,163,184,0.28)"
                      strokeWidth="1"
                    />
                    <text x="240" y="242" fill="#64748B" fontSize="9" fontFamily="monospace">
                      DEAD BRANCH
                    </text>
                    <text x="240" y="257" fill="#94A3B8" fontSize="10.5" fontFamily="monospace">
                      legacy.unused
                    </text>
                  </g>

                  {/* Scene 1+ Target Vulnerable Symbol Beacon & Crosshair */}
                  <g ref={discoveryPulseRef} style={{ transformOrigin: "480px 205px" }}>
                    <line x1="480" y1="140" x2="480" y2="270" stroke="rgba(239,68,68,0.22)" strokeWidth="1" strokeDasharray="2 3" />
                    <line x1="395" y1="205" x2="565" y2="205" stroke="rgba(239,68,68,0.22)" strokeWidth="1" strokeDasharray="2 3" />
                    <circle
                      cx="480"
                      cy="205"
                      r="52"
                      fill="rgba(239,68,68,0.12)"
                      stroke="rgba(239,68,68,0.38)"
                      strokeWidth="1"
                      className="beacon-pulse"
                    />
                    <rect
                      x="408"
                      y="182"
                      width="144"
                      height="46"
                      rx="2"
                      fill="#0A111F"
                      stroke="#EF4444"
                      strokeWidth="1.5"
                    />
                    <text x="420" y="201" fill="#EF4444" fontSize="9" fontFamily="monospace">
                      CVE-2023-32681
                    </text>
                    <text x="420" y="217" fill="#F8FAFC" fontSize="11" fontFamily="monospace">
                      requests.get
                    </text>
                  </g>

                  {/* Scene 4+ Evidence Convergence Brackets */}
                  <g
                    ref={evidenceRingRef}
                    style={{ opacity: 0, transformOrigin: "480px 205px" }}
                  >
                    <rect
                      x="386"
                      y="32"
                      width="186"
                      height="96"
                      rx="2"
                      fill="#06090F"
                      stroke="#F59E0B"
                      strokeWidth="1"
                    />
                    <text x="398" y="52" fill="#F59E0B" fontSize="9" fontFamily="monospace">
                      CONVERGED EVIDENCE
                    </text>
                    <text x="398" y="70" fill="#E2F1FF" fontSize="10" fontFamily="monospace">
                      • Static AST: REACHABLE
                    </text>
                    <text x="398" y="86" fill="#94A3B8" fontSize="10" fontFamily="monospace">
                      • Runtime: UNOBSERVED
                    </text>
                    <text x="398" y="102" fill="#F8FAFC" fontSize="10" fontFamily="monospace">
                      • Exploit Proven: FALSE
                    </text>
                    <text x="398" y="118" fill="#EF4444" fontSize="9.5" fontFamily="monospace">
                      OpenVEX: affected (v1)
                    </text>
                  </g>

                  {/* Scene 5+ What-If Simulated Remediated Edge & Badge */}
                  <line
                    ref={whatIfNewEdgeRef}
                    x1="300"
                    y1="135"
                    x2="480"
                    y2="205"
                    stroke="#10B981"
                    strokeWidth="2.4"
                    strokeDasharray="210"
                    strokeDashoffset="210"
                    style={{ opacity: 0 }}
                  />
                  <g ref={whatIfNewBadgeRef} style={{ opacity: 0 }}>
                    <rect
                      x="34"
                      y="32"
                      width="244"
                      height="56"
                      rx="2"
                      fill="#06090F"
                      stroke="#10B981"
                      strokeWidth="1.2"
                    />
                    <text x="46" y="52" fill="#34D399" fontSize="9" fontFamily="monospace">
                      SIMULATE: requests 2.28.1 -&gt; 2.31.0
                    </text>
                    <text x="46" y="71" fill="#E2F1FF" fontSize="10" fontFamily="monospace">
                      Range Fixed · CI Test Gate Required
                    </text>
                  </g>

                  {/* Scene 6+ Continuous Drift Trigger Banner */}
                  <g
                    ref={continuousWaveRef}
                    style={{ opacity: 0, transformOrigin: "300px 298px" }}
                  >
                    <rect
                      x="34"
                      y="280"
                      width="536"
                      height="36"
                      rx="2"
                      fill="#0A111F"
                      stroke="#38BDF8"
                      strokeWidth="1"
                    />
                    <text x="48" y="302" fill="#38BDF8" fontSize="10" fontFamily="monospace">
                      DRIFT MONITOR // SOURCE SHA + SBOM + OSV -&gt; OpenVEX v1 -&gt; v2
                    </text>
                  </g>
                </svg>
              </div>
            </div>
          </div>

          {/* Bottom interactive stage tabs */}
          <div className="border-t border-slate-800/80 bg-graphite/95 px-4 py-3">
            <div className="mx-auto flex max-w-7xl items-center gap-2 overflow-x-auto">
              {VEX_SCENES.map((scene, idx) => {
                const isAct = activeIdx === scene.index;
                return (
                  <button
                    key={scene.id}
                    ref={(el) => {
                      chapterRefs.current[idx] = el;
                    }}
                    type="button"
                    aria-pressed={isAct}
                    onClick={() => jumpToScene(scene)}
                    onKeyDown={(e) => {
                      if (e.key === "ArrowRight") {
                        const next = (idx + 1) % VEX_SCENES.length;
                        jumpToScene(VEX_SCENES[next]);
                        chapterRefs.current[next]?.focus();
                      } else if (e.key === "ArrowLeft") {
                        const prev = (idx - 1 + VEX_SCENES.length) % VEX_SCENES.length;
                        jumpToScene(VEX_SCENES[prev]);
                        chapterRefs.current[prev]?.focus();
                      }
                    }}
                    className={`shrink-0 border px-3 py-1.5 font-mono text-[11px] transition ${isAct
                        ? "border-signal-blue bg-signal-blue/15 text-signal-ice"
                        : "border-slate-800 text-slate-400 hover:border-slate-600 hover:text-slate-200"
                      }`}
                  >
                    {scene.code}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function GraphStageSvg({ activeIdx }: { activeIdx: number }) {
  return (
    <svg viewBox="0 0 600 280" className="w-full border border-slate-800 bg-navy-950 p-2" aria-hidden="true">
      <line x1="110" y1="140" x2="300" y2="140" stroke={activeIdx >= 1 ? "#38BDF8" : "#334155"} strokeWidth="2" />
      <line x1="300" y1="140" x2="485" y2="140" stroke={activeIdx === 4 ? "#10B981" : activeIdx >= 2 ? "#EF4444" : "#334155"} strokeWidth="2" strokeDasharray={activeIdx === 4 ? "4 3" : undefined} />
      <circle cx="110" cy="140" r="24" fill="#06090F" stroke="#38BDF8" strokeWidth="1.5" />
      <text x="110" y="144" textAnchor="middle" fill="#F8FAFC" fontSize="10" fontFamily="monospace">ENTRY</text>
      <circle cx="300" cy="140" r="24" fill="#06090F" stroke="#94A3B8" strokeWidth="1.5" />
      <text x="300" y="144" textAnchor="middle" fill="#F8FAFC" fontSize="10" fontFamily="monospace">CALL</text>
      <circle cx="485" cy="140" r="28" fill="#06090F" stroke={activeIdx >= 4 ? "#10B981" : "#EF4444"} strokeWidth="1.8" />
      <text x="485" y="144" textAnchor="middle" fill="#F8FAFC" fontSize="10" fontFamily="monospace">{activeIdx >= 4 ? "FIXED" : "CVE"}</text>
    </svg>
  );
}
