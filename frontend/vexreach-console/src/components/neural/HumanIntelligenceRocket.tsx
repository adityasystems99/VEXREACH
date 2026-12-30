"use client";

import { useEffect, useRef } from "react";
import type { NeuralMood } from "./scene";

type Point = {
  x: number;
  y: number;
  radius: number;
  phase: number;
  region: "rocket" | "left" | "right";
  accent: boolean;
  boundary: boolean;
};

type Link = {
  from: number;
  to: number;
  phase: number;
  outline?: boolean;
};

const ROCKET = [
  { x: 0.56, y: 0.08 },
  { x: 0.72, y: 0.28 },
  { x: 0.7, y: 0.64 },
  { x: 0.86, y: 0.82 },
  { x: 0.64, y: 0.77 },
  { x: 0.57, y: 0.92 },
  { x: 0.5, y: 0.77 },
  { x: 0.3, y: 0.82 },
  { x: 0.42, y: 0.64 },
  { x: 0.4, y: 0.28 },
];

function insideRocket(x: number, y: number): boolean {
  let inside = false;
  for (let i = 0, j = ROCKET.length - 1; i < ROCKET.length; j = i++) {
    const a = ROCKET[i];
    const b = ROCKET[j];
    const crosses = a.y > y !== b.y > y;
    if (crosses && x < ((b.x - a.x) * (y - a.y)) / (b.y - a.y) + a.x) inside = !inside;
  }
  return inside;
}

function randomSource(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

function createConstellation(): { points: Point[]; links: Link[] } {
  const random = randomSource(240519);
  const points: Point[] = [];

  for (let y = 0.12; y <= 0.86; y += 0.044) {
    for (let x = 0.31; x <= 0.85; x += 0.038) {
      const px = x + (random() - 0.5) * 0.018;
      const py = y + (random() - 0.5) * 0.02;
      if (insideRocket(px, py)) {
        points.push({
          x: px,
          y: py,
          radius: 0.8 + random() * 1.25,
          phase: random() * Math.PI * 2,
          region: "rocket",
          accent: random() > 0.83,
          boundary: false,
        });
      }
    }
  }

  for (let i = 0; i < 36; i++) {
    const y = 0.06 + random() * 0.9;
    points.push({
      x: 0.015 + random() * 0.25,
      y,
      radius: 0.55 + random() * 1.1,
      phase: random() * Math.PI * 2,
      region: "left",
      accent: random() > 0.9,
      boundary: false,
    });
    points.push({
      x: 0.79 + random() * 0.2,
      y: 0.06 + random() * 0.9,
      radius: 0.55 + random() * 1.1,
      phase: random() * Math.PI * 2,
      region: "right",
      accent: random() > 0.9,
      boundary: false,
    });
  }

  const links: Link[] = [];
  for (let edge = 0; edge < ROCKET.length; edge++) {
    const from = ROCKET[edge];
    const to = ROCKET[(edge + 1) % ROCKET.length];
    const segments = Math.ceil(Math.hypot(to.x - from.x, to.y - from.y) * 28);
    let previous = -1;
    for (let step = 0; step < segments; step++) {
      const progress = step / segments;
      const index = points.length;
      points.push({
        x: from.x + (to.x - from.x) * progress,
        y: from.y + (to.y - from.y) * progress,
        radius: 1.35 + random() * 0.7,
        phase: random() * Math.PI * 2,
        region: "rocket",
        accent: random() > 0.76,
        boundary: true,
      });
      if (previous >= 0) links.push({ from: previous, to: index, phase: random(), outline: true });
      previous = index;
    }
  }
  const firstOutline = points.findIndex((point) => point.boundary);
  if (firstOutline >= 0) {
    const lastOutline = points.length - 1;
    links.push({ from: lastOutline, to: firstOutline, phase: random(), outline: true });
  }

  for (let from = 0; from < points.length; from++) {
    const neighbors: { index: number; distance: number }[] = [];
    for (let to = from + 1; to < points.length; to++) {
      const a = points[from];
      const b = points[to];
      if (a.region !== b.region) continue;
      const dx = a.x - b.x;
      const dy = a.y - b.y;
      const distance = dx * dx + dy * dy;
      if (distance < (a.region === "rocket" ? 0.0031 : 0.0055)) {
        neighbors.push({ index: to, distance });
      }
    }
    neighbors.sort((a, b) => a.distance - b.distance);
    for (const neighbor of neighbors.slice(0, 4)) {
      links.push({ from, to: neighbor.index, phase: random() });
    }
  }

  return { points, links };
}

function readColor(host: HTMLElement, name: string, fallback: string): string {
  return getComputedStyle(host).getPropertyValue(name).trim() || fallback;
}

export default function HumanIntelligenceRocket({ mood = "calm" }: { mood?: NeuralMood }) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const container = host.current;
    const element = canvas.current;
    const context = element?.getContext("2d", { alpha: true });
    if (!container || !element || !context) {
      host.current?.setAttribute("data-fallback", "true");
      return;
    }

    const themeHost = container.closest<HTMLElement>("[data-theme]");
    const colorScheme = getComputedStyle(document.documentElement).colorScheme;
    container.dataset.theme = themeHost?.dataset.theme ?? (colorScheme.includes("light") ? "light" : "dark");

    const colors = {
      accent: readColor(container, "--vx-rocket-accent", "#c4a5ff"),
      soft: readColor(container, "--vx-rocket-soft", "#a77bf3"),
      cyan: readColor(container, "--vx-rocket-cyan", "#67e8f9"),
      warn: readColor(container, "--vx-rocket-warn", "#f5b971"),
      offline: readColor(container, "--vx-rocket-offline", "#fb7185"),
      mesh: readColor(container, "--vx-rocket-mesh", "rgba(207, 199, 218, 0.2)"),
      core: readColor(container, "--vx-rocket-core", "#f4effa"),
    };
    const { points, links } = createConstellation();
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let width = 0;
    let height = 0;
    let visible = true;
    let running = false;
    let frame = 0;
    let pixelRatio = 1;

    const resize = () => {
      const bounds = container.getBoundingClientRect();
      width = Math.max(1, bounds.width);
      height = Math.max(1, bounds.height);
      pixelRatio = Math.min(window.devicePixelRatio || 1, 2);
      element.width = Math.round(width * pixelRatio);
      element.height = Math.round(height * pixelRatio);
      element.style.width = `${width}px`;
      element.style.height = `${height}px`;
      context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
    };

    const paint = (time: number) => {
      context.clearRect(0, 0, width, height);
      const scale = Math.min(width, height);
      const offsetX = (width - scale) / 2;
      const offsetY = (height - scale) / 2;
      const px = (point: Point) => offsetX + point.x * scale + Math.sin(time * 0.45 + point.phase) * 1.1;
      const py = (point: Point) => offsetY + point.y * scale + Math.cos(time * 0.4 + point.phase) * 1.1;

      context.lineWidth = 0.65;
      for (const link of links) {
        const from = points[link.from];
        const to = points[link.to];
        context.globalAlpha = link.outline ? 0.72 : from.region === "rocket" ? 0.24 : 0.14;
        context.strokeStyle = from.accent || to.accent ? colors.cyan : colors.mesh;
        context.lineWidth = link.outline ? 1.15 : 0.65;
        context.beginPath();
        context.moveTo(px(from), py(from));
        context.lineTo(px(to), py(to));
        context.stroke();

        if (from.region === "rocket" && !link.outline) {
          const pulse = (time * 0.1 + link.phase) % 1;
          context.globalAlpha = 0.42 * (0.5 + 0.5 * Math.sin(time + link.phase * 8));
          context.fillStyle = link.phase > 0.82 ? colors.cyan : colors.soft;
          context.beginPath();
          context.arc(
            px(from) + (px(to) - px(from)) * pulse,
            py(from) + (py(to) - py(from)) * pulse,
            1.05,
            0,
            Math.PI * 2,
          );
          context.fill();
        }
      }

      for (const point of points) {
        const x = px(point);
        const y = py(point);
        const shimmer = 0.55 + 0.45 * Math.sin(time * 1.2 + point.phase);
        context.globalAlpha = point.boundary ? 0.72 + shimmer * 0.25 : point.region === "rocket" ? 0.48 + shimmer * 0.42 : 0.3 + shimmer * 0.35;
        context.fillStyle = point.accent ? colors.cyan : point.region === "rocket" ? colors.accent : colors.soft;
        context.beginPath();
        context.arc(x, y, point.radius * (point.boundary ? 1 : 0.85 + shimmer * 0.2), 0, Math.PI * 2);
        context.fill();
      }

      const centerX = offsetX + 0.57 * scale;
      const centerY = offsetY + 0.49 * scale;
      for (let i = 0; i < 68; i++) {
        const progress = i / 68;
        const angle = progress * Math.PI * 5.2 + time * 0.12;
        const radius = 2 + progress * scale * 0.12;
        context.globalAlpha = 0.28 + progress * 0.62;
        context.fillStyle = i % 9 === 0 ? colors.cyan : colors.soft;
        context.beginPath();
        context.arc(
          centerX + Math.cos(angle) * radius,
          centerY + Math.sin(angle) * radius * 0.68,
          i % 8 === 0 ? 1.55 : 0.9,
          0,
          Math.PI * 2,
        );
        context.fill();
      }

      const youX = offsetX + 0.425 * scale;
      const youY = offsetY + 0.57 * scale;
      const ringColor = colors.accent;
      context.globalAlpha = 0.24;
      context.strokeStyle = ringColor;
      context.lineWidth = 1;
      context.beginPath();
      context.arc(youX, youY, 15 + Math.sin(time * 1.4) * 1.2, 0, Math.PI * 2);
      context.stroke();
      context.globalAlpha = 1;
      context.strokeStyle = ringColor;
      context.lineWidth = 1.5;
      context.shadowColor = ringColor;
      context.shadowBlur = 12;
      context.beginPath();
      context.arc(youX, youY, 7, 0, Math.PI * 2);
      context.stroke();
      context.shadowBlur = 0;
      context.fillStyle = mood === "offline" ? colors.offline : mood === "warn" ? colors.warn : colors.accent;
      context.beginPath();
      context.arc(youX + 7, youY - 7, 2.4, 0, Math.PI * 2);
      context.fill();
      context.fillStyle = colors.core;
      context.font = "700 9px Inter, system-ui, sans-serif";
      context.textAlign = "left";
      context.letterSpacing = "1.5px";
      context.fillText("YOU", youX + 12, youY - 11);
      context.globalAlpha = 1;
    };

    const stop = () => {
      running = false;
      cancelAnimationFrame(frame);
    };
    const draw = (timestamp: number) => paint(reducedMotion.matches ? 0 : timestamp / 1000);
    const tick = (timestamp: number) => {
      if (!running) return;
      draw(timestamp);
      frame = requestAnimationFrame(tick);
    };
    const start = () => {
      if (running || !visible || document.hidden || reducedMotion.matches) {
        if (reducedMotion.matches) draw(0);
        return;
      }
      running = true;
      frame = requestAnimationFrame(tick);
    };
    const onVisibilityChange = () => (document.hidden ? stop() : start());
    const onMotionChange = () => {
      if (reducedMotion.matches) {
        stop();
        draw(0);
      } else {
        start();
      }
    };

    resize();
    draw(0);
    const resizeObserver = new ResizeObserver(() => {
      resize();
      draw(0);
    });
    resizeObserver.observe(container);
    const intersectionObserver = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      if (visible) start();
      else stop();
    });
    intersectionObserver.observe(container);
    document.addEventListener("visibilitychange", onVisibilityChange);
    reducedMotion.addEventListener("change", onMotionChange);
    start();

    return () => {
      stop();
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      reducedMotion.removeEventListener("change", onMotionChange);
      element.width = 0;
      element.height = 0;
    };
  }, [mood]);

  return (
    <div ref={host} className="vx-rocket-scene" aria-hidden="true">
      <svg className="vx-rocket-fallback" viewBox="0 0 640 640" focusable="false">
        <g className="vx-rocket-fallback__mesh">
          <path d="M360 52 460 180 448 410 540 520 405 486 365 586 320 486 188 520 264 410 250 180Z" />
          <path d="m96 120 50 80 46-33 38 66m-132 90 72-37 34 56 50-42m210-83 58-70 64 34-28 64m-120 94 82-47 57 59 44-28" />
        </g>
        <g className="vx-rocket-fallback__nodes">
          {[
            [360, 52], [320, 104], [400, 104], [280, 156], [360, 156], [440, 156],
            [260, 210], [315, 210], [370, 210], [430, 210], [260, 270], [315, 270],
            [370, 270], [430, 270], [260, 330], [315, 330], [370, 330], [430, 330],
            [270, 390], [320, 390], [375, 390], [430, 390], [235, 460], [300, 455],
            [365, 455], [430, 455], [500, 485], [275, 510], [340, 500], [390, 510],
            [340, 552], [105, 120], [146, 200], [192, 167], [230, 233], [100, 323],
            [172, 286], [206, 342], [520, 180], [578, 214], [492, 280], [552, 346],
          ].map(([cx, cy], index) => (
            <circle key={index} cx={cx} cy={cy} r={index % 5 === 0 ? 4 : 2.4} />
          ))}
          <circle className="vx-rocket-fallback__you" cx="272" cy="362" r="13" />
        </g>
        <path className="vx-rocket-fallback__spiral" d="M365 220c-45-22-87 5-79 39 7 28 54 28 62 4 7-20-19-33-36-20-13 10-5 25 6 25" />
        <text className="vx-rocket-fallback__label" x="294" y="346">YOU</text>
      </svg>
      <canvas ref={canvas} />
    </div>
  );
}
