/**
 * "Human intelligence" WebGL scene for the sign-in page (three.js).
 *
 * - A particle brain (cerebrum with folds, cerebellum, brain stem) assembles from a
 *   scattered cloud, breathes, twinkles and parts around the pointer.
 * - A constellation network drifts around it. Synapse pulses travel its edges, and
 *   more fire while the user types or signs in.
 * - Two orbit rings carry labelled pills and a "YOU" node, projected to HTML.
 * - Everything follows the pointer (or device tilt) with smoothed parallax.
 *
 * Purely decorative: it holds no data and makes no requests. It honours
 * prefers-reduced-motion (one still frame) and frees every GPU resource on stop().
 */
import * as THREE from "three";

export type NeuralSignal = "type" | "pending" | "idle" | "error";

export interface SceneOptions {
  host: HTMLElement;
  labels: HTMLElement[];
  you: HTMLElement | null;
  reducedMotion: boolean;
}

const VIOLET = new THREE.Color("#b57bff");
const LILAC = new THREE.Color("#f3ecff");
const ROSE = new THREE.Color("#fb7185");

/* ---------- deterministic randomness, so every visit draws the same brain ---------- */
function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function unitVector(rand: () => number): [number, number, number] {
  const u = rand() * 2 - 1;
  const th = rand() * Math.PI * 2;
  const s = Math.sqrt(1 - u * u);
  return [s * Math.cos(th), u, s * Math.sin(th)];
}

/* ---------- brain geometry (front faces -x, cerebellum and stem at the back +x) ---------- */
function brainGeometry(count: number): THREE.BufferGeometry {
  const rand = rng(1337);
  const pos = new Float32Array(count * 3);
  const scatter = new Float32Array(count * 3);
  const size = new Float32Array(count);
  const phase = new Float32Array(count);
  const tint = new Float32Array(count);

  for (let i = 0; i < count; i++) {
    const r = rand();
    let x: number;
    let y: number;
    let z: number;
    if (r < 0.8) {
      const [dx, dy, dz] = unitVector(rand);
      const side = dz >= 0 ? 1 : -1;
      const fold =
        1 +
        0.05 * Math.sin(dx * 11 + dy * 7) * Math.sin(dy * 9 - dz * 6) +
        0.03 * Math.sin(dx * 23 + dz * 19) * Math.cos(dy * 17);
      const shell = rand() < 0.86 ? 1 : 0.45 + rand() * 0.45;
      x = dx * 1.38 * fold * shell;
      y = dy * 0.98 * fold * shell;
      z = dz * 1.02 * fold * shell + side * 0.07;
      if (y < -0.25) y = -0.25 + (y + 0.25) * 0.45; // flat underside
      if (Math.abs(dz) < 0.13 && dy > 0) y -= (0.13 - Math.abs(dz)) * 1.1; // longitudinal fissure
      y += -0.08 * dx; // taller frontal lobe
    } else if (r < 0.91) {
      const [dx, dy, dz] = unitVector(rand);
      const fold = 1 + 0.07 * Math.sin(dy * 42);
      x = 0.8 + dx * 0.5 * fold;
      y = -0.62 + dy * 0.3 * fold;
      z = dz * 0.64 * fold;
    } else {
      const t = rand();
      const a = rand() * Math.PI * 2;
      const rad = 0.16 * (1 - t * 0.3) * (0.8 + rand() * 0.2);
      x = 0.3 + t * 0.14 + Math.cos(a) * rad * 0.85;
      y = -0.42 - t * 1.0;
      z = Math.sin(a) * rad;
    }
    pos.set([x, y, z], i * 3);

    const [sx, sy, sz] = unitVector(rand);
    const sr = 4 + rand() * 7;
    scatter.set([sx * sr, sy * sr * 0.6, sz * sr - 2], i * 3);

    size[i] = 13 + Math.pow(rand(), 4) * 46;
    phase[i] = rand();
    tint[i] = rand() < 0.2 ? 0.65 + rand() * 0.35 : rand() * 0.3;
  }

  const g = new THREE.BufferGeometry();
  g.setAttribute("position", new THREE.BufferAttribute(pos, 3));
  g.setAttribute("aScatter", new THREE.BufferAttribute(scatter, 3));
  g.setAttribute("aSize", new THREE.BufferAttribute(size, 1));
  g.setAttribute("aPhase", new THREE.BufferAttribute(phase, 1));
  g.setAttribute("aTint", new THREE.BufferAttribute(tint, 1));
  g.computeBoundingSphere();
  return g;
}

const BRAIN_VERT = /* glsl */ `
uniform float uTime, uAssemble, uPixelRatio, uScale, uEnergy, uAspect;
uniform vec2 uPointer;
attribute vec3 aScatter;
attribute float aSize, aPhase, aTint;
varying float vAlpha, vTint, vGlow;
void main() {
  float t = clamp(uAssemble * 1.25 - aPhase * 0.25, 0.0, 1.0);
  float e = 1.0 - pow(1.0 - t, 3.0);
  vec3 p = mix(aScatter, position, e);
  p *= 1.0 + 0.014 * sin(uTime * 1.2 + position.x * 2.3) + uEnergy * 0.025;
  p += normalize(position + 1e-4) * 0.018 * sin(uTime * 2.0 + aPhase * 6.2831);
  vec4 mv = modelViewMatrix * vec4(p, 1.0);
  vec4 clip = projectionMatrix * mv;
  vec2 d = clip.xy / clip.w - uPointer;
  d.x *= uAspect;
  float influence = smoothstep(0.22, 0.0, length(d)) * e;
  vec2 push = normalize(d + vec2(1e-5)) * influence * 0.045;
  push.x /= uAspect;
  clip.xy += push * clip.w;
  gl_Position = clip;
  float twinkle = 0.6 + 0.4 * sin(uTime * (1.2 + aPhase * 2.4) + aPhase * 40.0);
  vAlpha = twinkle * (0.35 + 0.65 * e);
  vTint = aTint;
  vGlow = influence;
  gl_PointSize = aSize * uPixelRatio * uScale * (1.0 + influence * 1.8 + uEnergy * 0.5) / -mv.z;
}`;

const BRAIN_FRAG = /* glsl */ `
uniform vec3 uColorA, uColorB, uAlert;
uniform float uEnergy, uError;
varying float vAlpha, vTint, vGlow;
void main() {
  float r = length(gl_PointCoord - 0.5);
  if (r > 0.5) discard;
  float core = pow(smoothstep(0.5, 0.0, r), 1.7);
  vec3 col = mix(uColorA, uColorB, vTint);
  col = mix(col, vec3(1.0), vGlow * 0.55);
  col = mix(col, uAlert, uError * 0.75);
  gl_FragColor = vec4(col, core * vAlpha * (0.8 + uEnergy * 0.35));
}`;

const NODE_VERT = /* glsl */ `
uniform float uPixelRatio, uScale, uTime, uFade;
attribute float aSize, aPhase;
attribute vec3 aColor;
varying vec3 vColor;
varying float vAlpha;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  vColor = aColor;
  float depth = clamp(1.0 - (-mv.z - 4.0) / 10.0, 0.25, 1.0);
  vAlpha = depth * uFade * (0.75 + 0.25 * sin(uTime * 1.5 + aPhase * 20.0));
  gl_PointSize = aSize * uPixelRatio * uScale / -mv.z;
}`;

const NODE_FRAG = /* glsl */ `
varying vec3 vColor;
varying float vAlpha;
void main() {
  float r = length(gl_PointCoord - 0.5);
  if (r > 0.5) discard;
  float ring = smoothstep(0.08, 0.0, abs(r - 0.36));
  float core = smoothstep(0.3, 0.0, r);
  float halo = smoothstep(0.5, 0.2, r) * 0.25;
  vec3 col = mix(vColor * 0.8, vec3(1.0), ring * 0.4);
  gl_FragColor = vec4(col, (ring * 0.9 + core * 0.75 + halo) * vAlpha);
}`;

const PULSE_VERT = /* glsl */ `
uniform float uPixelRatio, uScale;
attribute float aAlpha, aSize;
varying float vAlpha;
void main() {
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  gl_Position = projectionMatrix * mv;
  vAlpha = aAlpha;
  gl_PointSize = aSize * uPixelRatio * uScale / -mv.z;
}`;

const PULSE_FRAG = /* glsl */ `
uniform vec3 uColor;
varying float vAlpha;
void main() {
  float r = length(gl_PointCoord - 0.5);
  if (r > 0.5) discard;
  float g = pow(smoothstep(0.5, 0.0, r), 2.0);
  gl_FragColor = vec4(mix(uColor, vec3(1.0), g * 0.6), g * vAlpha);
}`;

interface Node {
  base: THREE.Vector3;
  amp: number;
  freq: number;
  phase: number;
  now: THREE.Vector3;
}

interface Pulse {
  edge: number;
  forward: boolean;
  t: number;
  speed: number;
  alive: boolean;
}

const TRAIL = 6;
const MAX_PULSES = 28;

export function startScene(opts: SceneOptions): () => void {
  const { host, labels, you, reducedMotion } = opts;
  const narrow = () => host.clientWidth < 760;

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setClearColor(0x000000, 0);
  const canvas = renderer.domElement;
  canvas.style.cssText = "position:absolute;inset:0;width:100%;height:100%;display:block";
  host.prepend(canvas);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
  camera.position.set(0, 0, 7);

  const disposables: { dispose(): void }[] = [];
  const track = <T extends { dispose(): void }>(x: T) => (disposables.push(x), x);
  const pixelRatio = renderer.getPixelRatio();

  /* ---------- brain ---------- */
  const brainUniforms = {
    uTime: { value: 0 },
    uAssemble: { value: reducedMotion ? 1 : 0 },
    uPixelRatio: { value: pixelRatio },
    uScale: { value: 1 },
    uEnergy: { value: 0 },
    uError: { value: 0 },
    uAspect: { value: 1 },
    uPointer: { value: new THREE.Vector2(9, 9) },
    uColorA: { value: LILAC },
    uColorB: { value: VIOLET },
    uAlert: { value: ROSE },
  };
  const brain = new THREE.Points(
    track(brainGeometry(narrow() ? 5200 : 9000)),
    track(
      new THREE.ShaderMaterial({
        uniforms: brainUniforms,
        vertexShader: BRAIN_VERT,
        fragmentShader: BRAIN_FRAG,
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      }),
    ),
  );
  const brainAnchor = new THREE.Group(); // layout position + scale
  const brainSpin = new THREE.Group(); // pointer-driven rotation
  brainSpin.add(brain);
  brainAnchor.add(brainSpin);
  scene.add(brainAnchor);

  /* ---------- orbit rings + labels ---------- */
  const rings: { line: THREE.Line; a: number; b: number; speed: number; offset: number }[] = [];
  const ringSpecs = [
    { a: 2.3, b: 2.3, tiltX: 0.52, tiltZ: 0.1, color: 0xffffff, opacity: 0.16, dashed: false, speed: 0.07 },
    { a: 2.9, b: 2.9, tiltX: 0.64, tiltZ: -0.14, color: 0xb57bff, opacity: 0.3, dashed: true, speed: -0.045 },
  ];
  ringSpecs.forEach((spec, i) => {
    const pts: THREE.Vector3[] = [];
    for (let k = 0; k <= 160; k++) {
      const th = (k / 160) * Math.PI * 2;
      pts.push(new THREE.Vector3(Math.cos(th) * spec.a, 0, Math.sin(th) * spec.b));
    }
    const g = track(new THREE.BufferGeometry().setFromPoints(pts));
    const m = track(
      spec.dashed
        ? new THREE.LineDashedMaterial({ color: spec.color, transparent: true, opacity: spec.opacity, dashSize: 0.06, gapSize: 0.08 })
        : new THREE.LineBasicMaterial({ color: spec.color, transparent: true, opacity: spec.opacity }),
    );
    const line = new THREE.Line(g, m);
    if (spec.dashed) line.computeLineDistances();
    line.rotation.set(spec.tiltX, 0, spec.tiltZ);
    brainAnchor.add(line);
    rings.push({ line, a: spec.a, b: spec.b, speed: spec.speed, offset: i * 2.1 });
  });

  // Small bright "planets" riding the rings.
  const planetGeo = track(new THREE.BufferGeometry());
  planetGeo.setAttribute("position", new THREE.BufferAttribute(new Float32Array(rings.length * 3), 3));
  planetGeo.setAttribute("aAlpha", new THREE.BufferAttribute(new Float32Array(rings.length).fill(1), 1));
  planetGeo.setAttribute("aSize", new THREE.BufferAttribute(new Float32Array([150, 110]), 1));
  const pulseUniformsBase = () => ({ uPixelRatio: { value: pixelRatio }, uScale: { value: 1 }, uColor: { value: LILAC } });
  const planetUniforms = pulseUniformsBase();
  const planets = new THREE.Points(
    planetGeo,
    track(
      new THREE.ShaderMaterial({
        uniforms: planetUniforms,
        vertexShader: PULSE_VERT,
        fragmentShader: PULSE_FRAG,
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      }),
    ),
  );
  scene.add(planets);

  /* ---------- constellation network ---------- */
  const rand = rng(42);
  const nodeCount = narrow() ? 64 : 120;
  const nodes: Node[] = [];
  for (let i = 0; i < nodeCount; i++) {
    nodes.push({
      base: new THREE.Vector3((rand() * 2 - 1) * 9.5, (rand() * 2 - 1) * 5, -6 + rand() * 6.5),
      amp: 0.08 + rand() * 0.22,
      freq: 0.15 + rand() * 0.35,
      phase: rand() * Math.PI * 2,
      now: new THREE.Vector3(),
    });
  }
  // The "YOU" node is index nodeCount; its base is set by layout().
  const youIndex = nodes.length;
  nodes.push({ base: new THREE.Vector3(), amp: 0.05, freq: 0.3, phase: 0, now: new THREE.Vector3() });

  const edges: [number, number][] = [];
  const seen = new Set<string>();
  const link = (a: number, b: number) => {
    const k = a < b ? `${a}-${b}` : `${b}-${a}`;
    if (a === b || seen.has(k)) return;
    seen.add(k);
    edges.push([a, b]);
  };
  const nearest = (i: number, n: number, pool: number) =>
    Array.from({ length: pool }, (_, j) => j)
      .filter((j) => j !== i)
      .sort((p, q) => nodes[p].base.distanceToSquared(nodes[i].base) - nodes[q].base.distanceToSquared(nodes[i].base))
      .slice(0, n);
  for (let i = 0; i < nodeCount; i++) {
    for (const j of nearest(i, 2 + (rand() < 0.35 ? 1 : 0), nodeCount)) {
      if (nodes[i].base.distanceTo(nodes[j].base) < 3.6) link(i, j);
    }
  }
  const adjacency: number[][] = nodes.map(() => []);
  const rebuildAdjacency = () => {
    adjacency.forEach((a) => (a.length = 0));
    edges.forEach(([a, b], e) => {
      adjacency[a].push(e);
      adjacency[b].push(e);
    });
  };
  const youEdgeStart = edges.length;

  const palette = [LILAC, VIOLET, new THREE.Color("#f5b971"), new THREE.Color("#7aa7ff"), new THREE.Color("#d8b4fe")];
  const nodePos = new Float32Array(nodes.length * 3);
  const nodeColor = new Float32Array(nodes.length * 3);
  const nodeSize = new Float32Array(nodes.length);
  const nodePhase = new Float32Array(nodes.length);
  nodes.forEach((_, i) => {
    const c = i === youIndex ? VIOLET : palette[Math.floor(rand() * palette.length)];
    nodeColor.set([c.r, c.g, c.b], i * 3);
    nodeSize[i] = i === youIndex ? 260 : 70 + Math.pow(rand(), 2) * 120;
    nodePhase[i] = rand();
  });
  const nodeGeo = track(new THREE.BufferGeometry());
  const nodePosAttr = new THREE.BufferAttribute(nodePos, 3).setUsage(THREE.DynamicDrawUsage);
  nodeGeo.setAttribute("position", nodePosAttr);
  nodeGeo.setAttribute("aColor", new THREE.BufferAttribute(nodeColor, 3));
  nodeGeo.setAttribute("aSize", new THREE.BufferAttribute(nodeSize, 1));
  nodeGeo.setAttribute("aPhase", new THREE.BufferAttribute(nodePhase, 1));
  const nodeUniforms = {
    uPixelRatio: { value: pixelRatio },
    uScale: { value: 1 },
    uTime: { value: 0 },
    uFade: { value: reducedMotion ? 1 : 0 },
  };
  const nodePoints = new THREE.Points(
    nodeGeo,
    track(
      new THREE.ShaderMaterial({
        uniforms: nodeUniforms,
        vertexShader: NODE_VERT,
        fragmentShader: NODE_FRAG,
        transparent: true,
        depthWrite: false,
      }),
    ),
  );
  nodePoints.frustumCulled = false;

  const MAX_EDGES = edges.length + 4;
  const edgePos = new Float32Array(MAX_EDGES * 6);
  const edgeGeo = track(new THREE.BufferGeometry());
  const edgePosAttr = new THREE.BufferAttribute(edgePos, 3).setUsage(THREE.DynamicDrawUsage);
  edgeGeo.setAttribute("position", edgePosAttr);
  const edgeMat = track(new THREE.LineBasicMaterial({ color: 0xc4b5fd, transparent: true, opacity: 0, depthWrite: false }));
  const edgeLines = new THREE.LineSegments(edgeGeo, edgeMat);
  edgeLines.frustumCulled = false;

  const network = new THREE.Group();
  network.add(edgeLines, nodePoints);
  scene.add(network);

  /* ---------- synapse pulses ---------- */
  const pulses: Pulse[] = Array.from({ length: MAX_PULSES }, () => ({ edge: 0, forward: true, t: 0, speed: 1, alive: false }));
  const pulsePos = new Float32Array(MAX_PULSES * TRAIL * 3);
  const pulseAlpha = new Float32Array(MAX_PULSES * TRAIL);
  const pulseSize = new Float32Array(MAX_PULSES * TRAIL);
  for (let p = 0; p < MAX_PULSES; p++) for (let k = 0; k < TRAIL; k++) pulseSize[p * TRAIL + k] = 170 * (1 - k / TRAIL);
  const pulseGeo = track(new THREE.BufferGeometry());
  const pulsePosAttr = new THREE.BufferAttribute(pulsePos, 3).setUsage(THREE.DynamicDrawUsage);
  const pulseAlphaAttr = new THREE.BufferAttribute(pulseAlpha, 1).setUsage(THREE.DynamicDrawUsage);
  pulseGeo.setAttribute("position", pulsePosAttr);
  pulseGeo.setAttribute("aAlpha", pulseAlphaAttr);
  pulseGeo.setAttribute("aSize", new THREE.BufferAttribute(pulseSize, 1));
  const pulseUniforms = { ...pulseUniformsBase(), uColor: { value: VIOLET } };
  const pulsePoints = new THREE.Points(
    pulseGeo,
    track(
      new THREE.ShaderMaterial({
        uniforms: pulseUniforms,
        vertexShader: PULSE_VERT,
        fragmentShader: PULSE_FRAG,
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      }),
    ),
  );
  pulsePoints.frustumCulled = false;
  network.add(pulsePoints);

  const spawn = (edge?: number, fromNode?: number) => {
    const slot = pulses.find((p) => !p.alive);
    if (!slot || edges.length === 0) return;
    let e = edge ?? Math.floor(Math.random() * edges.length);
    if (fromNode !== undefined && adjacency[fromNode].length) {
      e = adjacency[fromNode][Math.floor(Math.random() * adjacency[fromNode].length)];
    }
    slot.edge = e;
    slot.forward = fromNode !== undefined ? edges[e][0] === fromNode : Math.random() < 0.5;
    slot.t = 0;
    slot.speed = 0.45 + Math.random() * 0.5;
    slot.alive = true;
  };

  /* ---------- layout ---------- */
  let width = 1;
  let height = 1;
  const layout = () => {
    width = Math.max(1, host.clientWidth);
    height = Math.max(1, host.clientHeight);
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    const halfH = Math.tan(THREE.MathUtils.degToRad(camera.fov / 2)) * camera.position.z;
    const halfW = halfH * camera.aspect;
    const wide = width >= 900 && camera.aspect >= 1.1;
    const s = wide ? Math.min(1.2, halfH * 0.42) : Math.min(1.0, (halfW * 0.62) / 1.45);
    brainAnchor.scale.setScalar(s);
    const brainY = wide ? 0.05 : halfH * 0.46;
    brainAnchor.position.set(wide ? halfW * 0.44 : 0, brainY, 0);

    // Re-seat the YOU node just past the card's right edge (card: 440px wide, 48/80px from
    // the left), never inside the brain, and wire it to its nearest neighbours.
    const cardRightPx = (width >= 1024 ? 80 : 48) + 440 + 60;
    const youX = wide ? Math.min(-halfW + (cardRightPx / width) * 2 * halfW, halfW * 0.44 - 1.7 * s) : halfW * 0.4;
    nodes[youIndex].base.set(youX, wide ? -1.25 * s : brainY - 1.5 * s, 0.8);
    edges.length = youEdgeStart;
    seen.clear();
    edges.forEach(([a, b]) => seen.add(a < b ? `${a}-${b}` : `${b}-${a}`));
    for (const j of nearest(youIndex, 4, nodeCount)) link(youIndex, j);
    rebuildAdjacency();
    edgeGeo.setDrawRange(0, edges.length * 2);

    const scale = height / 900;
    brainUniforms.uScale.value = scale;
    brainUniforms.uAspect.value = camera.aspect;
    nodeUniforms.uScale.value = scale;
    pulseUniforms.uScale.value = scale;
    planetUniforms.uScale.value = scale;
  };
  layout();

  /* ---------- input ---------- */
  const pointerTarget = new THREE.Vector2(0, 0);
  const pointer = new THREE.Vector2(0, 0);
  let pointerInside = false;
  const onPointerMove = (e: PointerEvent) => {
    const r = host.getBoundingClientRect();
    pointerTarget.set(((e.clientX - r.left) / r.width) * 2 - 1, -(((e.clientY - r.top) / r.height) * 2 - 1));
    pointerInside = true;
  };
  const onPointerLeave = () => {
    pointerTarget.set(0, 0);
    pointerInside = false;
  };
  const onOrientation = (e: DeviceOrientationEvent) => {
    if (e.gamma == null || e.beta == null) return;
    pointerTarget.set(THREE.MathUtils.clamp(e.gamma / 30, -1, 1), THREE.MathUtils.clamp((45 - e.beta) / 30, -1, 1));
  };

  let energyTarget = 0;
  let pending = false;
  let typeBoost = 0;
  const onSignal = (e: Event) => {
    const s = (e as CustomEvent<NeuralSignal>).detail;
    if (s === "type") {
      typeBoost = Math.min(1, typeBoost + 0.25);
      spawn(undefined, youIndex);
    } else if (s === "pending") {
      pending = true;
      for (let i = 0; i < 6; i++) spawn(undefined, youIndex);
    } else if (s === "idle") {
      pending = false;
    } else if (s === "error") {
      pending = false;
      brainUniforms.uError.value = 1;
    }
  };

  /* ---------- per-frame update ---------- */
  const tmp = new THREE.Vector3();
  const center = new THREE.Vector3();
  let time = 0;
  let spawnClock = 0;

  const projectTo = (el: HTMLElement | null, world: THREE.Vector3, behind: boolean) => {
    if (!el) return;
    tmp.copy(world).project(camera);
    const x = (tmp.x * 0.5 + 0.5) * width;
    const y = (-tmp.y * 0.5 + 0.5) * height;
    el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -50%) scale(${behind ? 0.88 : 1})`;
    el.style.opacity = behind ? "0.35" : "1";
  };

  const update = (dt: number, realDt = dt) => {
    time += dt;
    const ease = 1 - Math.exp(-dt * 4.5);
    pointer.lerp(pointerTarget, ease);

    // Assemble, energy, error flash.
    // Intro runs on wall-clock time, so slow devices still finish it in about 3 s.
    brainUniforms.uAssemble.value = Math.min(1, brainUniforms.uAssemble.value + realDt / 2.8);
    nodeUniforms.uFade.value = Math.min(1, nodeUniforms.uFade.value + realDt / 2.2);
    edgeMat.opacity = 0.14 * nodeUniforms.uFade.value;
    typeBoost = Math.max(0, typeBoost - dt * 0.6);
    energyTarget = pending ? 1 : typeBoost * 0.6;
    brainUniforms.uEnergy.value += (energyTarget - brainUniforms.uEnergy.value) * (1 - Math.exp(-dt * 3));
    brainUniforms.uError.value = Math.max(0, brainUniforms.uError.value - dt * 1.4);
    brainUniforms.uTime.value = time;
    nodeUniforms.uTime.value = time;
    if (pointerInside) brainUniforms.uPointer.value.copy(pointer);
    else brainUniforms.uPointer.value.set(9, 9); // off-screen: no particles part

    // Parallax: camera drifts with the pointer, brain turns toward it.
    camera.position.x = pointer.x * 0.5;
    camera.position.y = pointer.y * 0.32;
    camera.lookAt(0, 0, 0);
    brainSpin.rotation.y = -0.35 + Math.sin(time * 0.12) * 0.42 + pointer.x * 0.55;
    brainSpin.rotation.x = 0.06 - pointer.y * 0.28;
    brainSpin.rotation.z = Math.sin(time * 0.2) * 0.03;
    network.rotation.y = pointer.x * 0.06;
    network.rotation.x = -pointer.y * 0.04;

    // Nodes drift.
    nodes.forEach((n, i) => {
      n.now.set(
        n.base.x + Math.sin(time * n.freq + n.phase) * n.amp,
        n.base.y + Math.cos(time * n.freq * 0.8 + n.phase) * n.amp,
        n.base.z + Math.sin(time * n.freq * 0.6 + n.phase * 2) * n.amp * 0.5,
      );
      nodePos.set([n.now.x, n.now.y, n.now.z], i * 3);
    });
    nodePosAttr.needsUpdate = true;
    edges.forEach(([a, b], e) => {
      edgePos.set([nodes[a].now.x, nodes[a].now.y, nodes[a].now.z, nodes[b].now.x, nodes[b].now.y, nodes[b].now.z], e * 6);
    });
    edgePosAttr.needsUpdate = true;

    // Pulses.
    spawnClock += dt * (pending ? 9 : 1.4 + typeBoost * 4);
    while (spawnClock > 1) {
      spawnClock -= 1;
      spawn();
    }
    pulses.forEach((p, i) => {
      if (p.alive) {
        p.t += dt * p.speed * (pending ? 1.8 : 1);
        if (p.t >= 1 + TRAIL * 0.05) {
          const [a, b] = edges[p.edge] ?? [0, 0];
          const end = p.forward ? b : a;
          p.alive = false;
          if (Math.random() < 0.55 && adjacency[end]?.length) spawn(undefined, end);
        }
      }
      const [a, b] = edges[p.edge] ?? [0, 0];
      const from = nodes[p.forward ? a : b].now;
      const to = nodes[p.forward ? b : a].now;
      for (let k = 0; k < TRAIL; k++) {
        const t = THREE.MathUtils.clamp(p.t - k * 0.05, 0, 1);
        tmp.lerpVectors(from, to, t);
        const idx = i * TRAIL + k;
        pulsePos.set([tmp.x, tmp.y, tmp.z], idx * 3);
        const visible = p.alive && p.t - k * 0.05 > 0 && p.t - k * 0.05 < 1;
        pulseAlpha[idx] = visible ? (1 - k / TRAIL) * 0.95 : 0;
      }
    });
    pulsePosAttr.needsUpdate = true;
    pulseAlphaAttr.needsUpdate = true;

    // Ring planets + HTML labels.
    scene.updateMatrixWorld();
    brainAnchor.getWorldPosition(center);
    const planetPos = planetGeo.getAttribute("position") as THREE.BufferAttribute;
    rings.forEach((ring, i) => {
      const th = time * ring.speed + ring.offset;
      tmp.set(Math.cos(th) * ring.a, 0, Math.sin(th) * ring.b).applyMatrix4(ring.line.matrixWorld);
      planetPos.setXYZ(i, tmp.x, tmp.y, tmp.z);
    });
    planetPos.needsUpdate = true;
    labels.forEach((el, i) => {
      const ring = rings[i % rings.length];
      const th = time * ring.speed * 0.8 + ring.offset + Math.PI * (0.65 + i * 0.9);
      tmp.set(Math.cos(th) * ring.a, 0, Math.sin(th) * ring.b).applyMatrix4(ring.line.matrixWorld);
      const behind = tmp.z < center.z - 0.2;
      projectTo(el, tmp.clone(), behind);
    });
    projectTo(you, tmp.copy(nodes[youIndex].now).add(new THREE.Vector3(0, -0.42, 0)), false);
  };

  /* ---------- loop ---------- */
  let raf = 0;
  let last = performance.now();
  const frame = (now: number) => {
    const elapsed = (now - last) / 1000;
    last = now;
    update(Math.min(0.05, elapsed), Math.min(0.25, elapsed));
    renderer.render(scene, camera);
    raf = requestAnimationFrame(frame);
  };
  const still = () => {
    update(0);
    renderer.render(scene, camera);
  };

  const ro = new ResizeObserver(() => {
    layout();
    if (reducedMotion) still();
  });
  ro.observe(host);
  window.addEventListener("vx-neural", onSignal);

  if (reducedMotion) {
    still();
  } else {
    window.addEventListener("pointermove", onPointerMove, { passive: true });
    document.documentElement.addEventListener("pointerleave", onPointerLeave);
    window.addEventListener("deviceorientation", onOrientation, { passive: true });
    for (let i = 0; i < 6; i++) spawn();
    raf = requestAnimationFrame(frame);
  }

  return () => {
    cancelAnimationFrame(raf);
    ro.disconnect();
    window.removeEventListener("vx-neural", onSignal);
    window.removeEventListener("pointermove", onPointerMove);
    document.documentElement.removeEventListener("pointerleave", onPointerLeave);
    window.removeEventListener("deviceorientation", onOrientation);
    disposables.forEach((d) => d.dispose());
    renderer.dispose();
    renderer.forceContextLoss();
    canvas.remove();
  };
}
