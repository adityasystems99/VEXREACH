export type SceneId =
  | "keyhole"
  | "night-field"
  | "release"
  | "flower"
  | "iris"
  | "first-hop";

export interface SceneDefinition {
  readonly index: number;
  readonly id: SceneId;
  readonly numeral: string;
  readonly title: string;
  /** Normalized progress range [start, end] across the continuous scroll stage */
  readonly start: number;
  readonly end: number;
  /** Anchor midpoint inside the continuous scrub timeline */
  readonly anchor: number;
}

export const SCENES: readonly SceneDefinition[] = [
  {
    index: 0,
    id: "keyhole",
    numeral: "I",
    title: "The Keyhole",
    start: 0.0,
    end: 0.16,
    anchor: 0.04,
  },
  {
    index: 1,
    id: "night-field",
    numeral: "II",
    title: "The Night Field",
    start: 0.16,
    end: 0.34,
    anchor: 0.25,
  },
  {
    index: 2,
    id: "release",
    numeral: "III",
    title: "The Release",
    start: 0.34,
    end: 0.56,
    anchor: 0.45,
  },
  {
    index: 3,
    id: "flower",
    numeral: "IV",
    title: "The Flower",
    start: 0.56,
    end: 0.75,
    anchor: 0.65,
  },
  {
    index: 4,
    id: "iris",
    numeral: "V",
    title: "The Iris",
    start: 0.75,
    end: 0.9,
    anchor: 0.82,
  },
  {
    index: 5,
    id: "first-hop",
    numeral: "VI",
    title: "The First Hop",
    start: 0.9,
    end: 1.0,
    anchor: 0.96,
  },
] as const;
