import type { SceneId } from "./scenes";

export interface SceneCopy {
  readonly id: SceneId;
  readonly eyebrow: string;
  /** Leading word starting with S rendered with the signature Script S drop/inline treatment */
  readonly scriptLeadWord: string;
  readonly headlineRest: string;
  readonly secondaryLine?: string;
  readonly technicalNote: string;
  readonly statusTag: string;
}

export interface NavigationLinkConfig {
  readonly label: string;
  readonly href: string;
  readonly enabled: boolean;
  readonly description: string;
}

export interface SiteConfig {
  readonly protocolName: string;
  readonly codename: string;
  readonly signatureLetter: "S";
  readonly scrollPrompt: string;
  readonly navigation: readonly NavigationLinkConfig[];
}

export const SITE_CONFIG: SiteConfig = {
  protocolName:
    process.env.NEXT_PUBLIC_PROTOCOL_NAME?.trim() || "Private Relay Protocol",
  codename: process.env.NEXT_PUBLIC_PROTOCOL_CODENAME?.trim() || "Sillage",
  signatureLetter: "S",
  scrollPrompt: "Scroll to enter the field",
  navigation: [
    {
      label: "The Film",
      href: "/",
      enabled: true,
      description: "Six-scene interactive botanical relay experience",
    },
    {
      label: "Protocol",
      href: "/protocol",
      enabled: true,
      description: "Relay separation model and configurable network overview",
    },
    {
      label: "Architecture Spec",
      href: "/spec",
      enabled: true,
      description: "Draft architectural parameters & open specification slots",
    },
    {
      label: "Become a Hop",
      href: "/relay",
      enabled: true,
      description: "Participate in relay availability & operator readiness",
    },
  ],
};

export const SCENE_COPY: Record<SceneId, SceneCopy> = {
  keyhole: {
    id: "keyhole",
    eyebrow: "Scene I · Aperture",
    scriptLeadWord: "Send",
    headlineRest: " first. Be seen later.",
    secondaryLine: "Through a narrow aperture in a quiet night.",
    technicalNote:
      "A relay architecture where initiation begins locally before any public witness converges on origin.",
    statusTag: "Ingress",
  },
  "night-field": {
    id: "night-field",
    eyebrow: "Scene II · Exposure Horizon",
    scriptLeadWord: "Stillness",
    headlineRest: " holds while the horizon burns.",
    secondaryLine:
      "What moves in direct view is vulnerable to observation; only what separates survives the front.",
    technicalNote:
      "Configurable privacy boundary: separating who originates traffic from how packets traverse public edges.",
    statusTag: "Horizon",
  },
  release: {
    id: "release",
    eyebrow: "Scene III · Dispersion",
    scriptLeadWord: "Scattered",
    headlineRest: " across paths no single listener owns.",
    secondaryLine: "The head turns; light payloads lift into distinct trajectories.",
    technicalNote:
      "Hop paths are selected via configurable forwarding stages—preventing a single intermediary from holding both source and destination context.",
    statusTag: "Multi-Hop Draft",
  },
  flower: {
    id: "flower",
    eyebrow: "Scene IV · Unfolding Separation",
    scriptLeadWord: "Structure",
    headlineRest: " blooms where exposure once stood.",
    secondaryLine: "Identity sheds cleanly from transport.",
    technicalNote:
      "Layering separates sender metadata from payload routing layers. Exact cryptographic primitives and cipher suites remain configurable pending spec finalization.",
    statusTag: "Decoupled Layers",
  },
  iris: {
    id: "iris",
    eyebrow: "Scene V · Quiet Convergence",
    scriptLeadWord: "Signals",
    headlineRest: " drift outward; the aperture gathers in the dark.",
    secondaryLine: "Readings peel away with the petals until only clean verification remains.",
    technicalNote:
      "Telemetry annotations shown in the iris represent architectural telemetry slots (hop index, epoch window, witness fragment) kept abstract prior to protocol freeze.",
    statusTag: "Configurable Telemetry",
  },
  "first-hop": {
    id: "first-hop",
    eyebrow: "Scene VI · Invitation",
    scriptLeadWord: "Someone",
    headlineRest: " is waiting beyond the field.",
    secondaryLine: "Be someone else's first hop.",
    technicalNote:
      "Relay resilience scales with independent first-hop participants rather than centralized trust anchors.",
    statusTag: "Open Participation",
  },
};

export interface ActionCTA {
  readonly id: string;
  readonly label: string;
  readonly detail: string;
  readonly href?: string;
  readonly actionType: "route" | "drawer";
  readonly active: boolean;
}

/**
 * Only actions backed by genuinely implemented routes or in-app experiences are marked active.
 */
export const FINAL_ACTIONS: readonly ActionCTA[] = [
  {
    id: "explore-protocol",
    label: "Explore the protocol",
    detail: "Interactive overview of separation layers & simulated topology",
    href: "/protocol",
    actionType: "route",
    active: true,
  },
  {
    id: "read-spec",
    label: "Read the architecture draft",
    detail: "Configurable technical specification placeholders & invariants",
    href: "/spec",
    actionType: "route",
    active: true,
  },
  {
    id: "become-relay",
    label: "Become a relay operator",
    detail: "View draft node requirements & register interest locally",
    href: "/relay",
    actionType: "route",
    active: true,
  },
  {
    id: "join-project",
    label: "Join the project",
    detail: "View open architecture milestones and contribution channels",
    actionType: "drawer",
    active: true,
  },
];
