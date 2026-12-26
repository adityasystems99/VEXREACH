export interface AnimationSettings {
  /** Total height in viewport multiples (vh * 100) of the continuous scroll track */
  readonly scrollStageHeightVh: number;
  /** GSAP ScrollTrigger scrub damping in seconds */
  readonly scrollScrubSeconds: number;
  /** Ambient dust motes in the background night sky */
  readonly ambientParticlesDesktop: number;
  readonly ambientParticlesMobile: number;
  /** Luminous dandelion seeds attached to the head and released during Scene 3 */
  readonly dandelionSeedsDesktop: number;
  readonly dandelionSeedsMobile: number;
  /** Outer glowing flower petals unfolded during Scene 4 */
  readonly flowerPetalsCount: number;
  /** Readings & geometric telemetry shards drifting outward in Scene 5 */
  readonly irisReadingsCount: number;
}

export const ANIMATION_SETTINGS: AnimationSettings = {
  scrollStageHeightVh: 720,
  scrollScrubSeconds: 0.75,
  ambientParticlesDesktop: 44,
  ambientParticlesMobile: 18,
  dandelionSeedsDesktop: 36,
  dandelionSeedsMobile: 20,
  flowerPetalsCount: 14,
  irisReadingsCount: 14,
};

export interface IrisReadingToken {
  readonly label: string;
  readonly value: string;
  readonly angleDeg: number;
  readonly distance: number;
}

/**
 * Abstract architectural telemetry labels — kept intentionally non-prescriptive until protocol details lock.
 */
export const IRIS_READINGS: readonly IrisReadingToken[] = [
  { label: "HOP·01", value: "ingress.sep", angleDeg: -58, distance: 210 },
  { label: "EPOCH", value: "window.sync", angleDeg: -22, distance: 245 },
  { label: "HDR", value: "unlinked", angleDeg: 18, distance: 230 },
  { label: "PATH", value: "forward.only", angleDeg: 52, distance: 215 },
  { label: "TRACE", value: "zero.origin", angleDeg: 118, distance: 225 },
  { label: "RELAY", value: "peer.set", angleDeg: 156, distance: 240 },
  { label: "LAYER", value: "encap.slot", angleDeg: 202, distance: 235 },
  { label: "CLOCK", value: "drift.bound", angleDeg: 242, distance: 210 },
  { label: "EDGE", value: "blind.exit", angleDeg: 278, distance: 235 },
  { label: "STATE", value: "ephemeral", angleDeg: 315, distance: 220 },
];
