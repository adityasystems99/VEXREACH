/**
 * main.js — Private Relay Launch Page
 * GSAP ScrollTrigger drives a 0→1 progress variable.
 * A single rAF loop renders all canvas scenes keyed to that progress.
 */

import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

import { Keyhole }   from './scene/keyhole.js';
import { Field }     from './scene/field.js';
import { Dandelion } from './scene/dandelion.js';
import { Bloom }     from './scene/bloom.js';
import { Iris }      from './scene/iris.js';
import { Readouts }  from './scene/readouts.js';

gsap.registerPlugin(ScrollTrigger);

/* ── Reduced-motion bail-out ─────────────────────────────── */
const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ── Canvas setup ────────────────────────────────────────── */
const canvas = document.getElementById('scene');
const ctx = canvas.getContext('2d');

let W = 0, H = 0;
const DPR = Math.min(window.devicePixelRatio || 1, 2);

function resize() {
  W = window.innerWidth;
  H = window.innerHeight;
  canvas.width  = W * DPR;
  canvas.height = H * DPR;
  canvas.style.width  = W + 'px';
  canvas.style.height = H + 'px';
  ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
}
resize();
window.addEventListener('resize', resize);

/* ── Scene instances ─────────────────────────────────────── */
const field     = new Field();
const dandelion = new Dandelion();
const bloom     = new Bloom();
const iris      = new Iris();
const readouts  = new Readouts();
const keyhole   = new Keyhole();

/* ── Scroll progress ─────────────────────────────────────── */
let progress = 0;

if (!prefersReduced) {
  ScrollTrigger.create({
    trigger: '#scroll-track',
    start: 'top top',
    end: 'bottom bottom',
    scrub: 0.3,
    onUpdate(self) {
      progress = self.progress;
    },
  });
}

/* ── Copy-block crossfade ────────────────────────────────── */
const blocks = document.querySelectorAll('.copy-block');
const BLOCK_COUNT = blocks.length; // 6

function updateCopy() {
  for (let i = 0; i < BLOCK_COUNT; i++) {
    const start = i / BLOCK_COUNT;
    const end   = (i + 1) / BLOCK_COUNT;
    const span  = end - start;

    const fadeIn  = start + span * 0.05;
    const holdIn  = start + span * 0.20;
    const holdOut = start + span * 0.75;
    const fadeOut = start + span * 0.95;

    let opacity = 0;
    let yShift  = 20;

    if (progress >= fadeIn && progress <= fadeOut) {
      if (progress < holdIn) {
        const t = (progress - fadeIn) / (holdIn - fadeIn);
        opacity = t;
        yShift  = 20 * (1 - t);
      } else if (progress <= holdOut) {
        opacity = 1;
        yShift  = 0;
      } else {
        const t = (progress - holdOut) / (fadeOut - holdOut);
        opacity = 1 - t;
        yShift  = -15 * t;
      }
    }

    blocks[i].style.opacity   = opacity;
    blocks[i].style.transform = `translateY(calc(-50% + ${yShift}px))`;
  }
}

/* ── Progress thumb ──────────────────────────────────────── */
const thumb = document.getElementById('progress-thumb');

function updateThumb() {
  if (thumb) {
    thumb.style.top = (progress * 100) + '%';
  }
}

/* ── Render loop ─────────────────────────────────────────── */
let running = true;

document.addEventListener('visibilitychange', () => {
  running = !document.hidden;
  if (running) requestAnimationFrame(frame);
});

function frame() {
  if (!running) return;

  ctx.clearRect(0, 0, W, H);

  // render order: background → elements → overlay
  field.draw(ctx, progress, W, H);
  dandelion.draw(ctx, progress, W, H);
  bloom.draw(ctx, progress, W, H);
  iris.draw(ctx, progress, W, H);
  readouts.draw(ctx, progress, W, H);
  keyhole.draw(ctx, progress, W, H); // overlay last

  updateCopy();
  updateThumb();

  requestAnimationFrame(frame);
}

if (!prefersReduced) {
  requestAnimationFrame(frame);
} else {
  // For reduced motion: show all copy blocks, hide canvas (CSS handles it)
  blocks.forEach(b => { b.style.opacity = '1'; b.style.transform = 'none'; });
}
