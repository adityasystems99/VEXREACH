/**
 * Dandelion — visible from ~0.15
 *   Stem + head: luminous bezier, radial seed positions
 *   Sway: 0.20 → 0.30 — damped sine on stem angle
 *   Seed release: 0.30 → 0.50 — seeds detach & drift
 */

const TAU = Math.PI * 2;
const SEED_COUNT = 50;

function lerp(a, b, t) { return a + (b - a) * t; }

export class Dandelion {
  constructor() {
    this.seeds = [];
    this.initialized = false;
  }

  _init(w, h) {
    this.initialized = true;
    this.cx = w * 0.52;        // stem base x
    this.baseY = h * 0.95;     // stem base y
    this.headY = h * 0.35;     // head center y (before sway)
    this.stemLen = this.baseY - this.headY;

    // generate seeds in a radial pattern
    this.seeds = [];
    for (let i = 0; i < SEED_COUNT; i++) {
      const angle = (i / SEED_COUNT) * TAU + (Math.random() - 0.5) * 0.15;
      const dist = 12 + Math.random() * 22;
      const detachAt = 0.30 + (i / SEED_COUNT) * 0.18 + Math.random() * 0.02;
      this.seeds.push({
        angle,
        dist,
        detachAt,
        detached: false,
        // flight state
        x: 0, y: 0,
        vx: 0, vy: 0,
        trail: [],
        parachuteSpokes: 5 + Math.floor(Math.random() * 4),
        driftAngle: angle + (Math.random() - 0.5) * 0.6,
        driftSpeed: 0.5 + Math.random() * 1.2,
        floatOsc: Math.random() * TAU,
      });
    }
  }

  draw(ctx, progress, w, h) {
    if (progress < 0.12 || progress > 0.55) return;

    if (!this.initialized || this._lastW !== w) {
      this._lastW = w;
      this._init(w, h);
    }

    const appear = Math.min(1, (progress - 0.12) / 0.06); // fade in 0.12→0.18

    // --- sway ---
    let swayAngle = 0;
    if (progress >= 0.20 && progress <= 0.30) {
      const st = (progress - 0.20) / 0.10; // 0→1
      const damping = Math.exp(-st * 3);
      swayAngle = Math.sin(st * TAU * 2) * damping * 0.06; // radians
    }

    // stem tip (head center) after sway
    const headX = this.cx + Math.sin(swayAngle) * this.stemLen;
    const headCY = this.baseY - Math.cos(swayAngle) * this.stemLen;

    // --- draw stem ---
    ctx.save();
    ctx.globalAlpha = appear * 0.9;
    ctx.strokeStyle = '#a8c77a';
    ctx.lineWidth = 2;
    ctx.shadowColor = '#a8c77a';
    ctx.shadowBlur = 10;
    ctx.beginPath();
    ctx.moveTo(this.cx, this.baseY);
    const cp1x = this.cx + swayAngle * this.stemLen * 0.3;
    const cp1y = this.baseY - this.stemLen * 0.4;
    const cp2x = headX - swayAngle * this.stemLen * 0.1;
    const cp2y = headCY + this.stemLen * 0.2;
    ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, headX, headCY);
    ctx.stroke();
    ctx.shadowBlur = 0;

    // --- draw head core ---
    ctx.fillStyle = 'rgba(252,234,187,0.5)';
    ctx.beginPath();
    ctx.arc(headX, headCY, 5, 0, TAU);
    ctx.fill();

    // --- seeds ---
    for (const s of this.seeds) {
      if (!s.detached && progress >= s.detachAt) {
        // detach
        s.detached = true;
        s.x = headX + Math.cos(s.angle) * s.dist;
        s.y = headCY + Math.sin(s.angle) * s.dist;
        s.vx = Math.cos(s.driftAngle) * s.driftSpeed;
        s.vy = Math.sin(s.driftAngle) * s.driftSpeed - 0.5;
        s.trail = [];
      }

      if (!s.detached) {
        // draw attached seed
        const sx = headX + Math.cos(s.angle + swayAngle) * s.dist;
        const sy = headCY + Math.sin(s.angle + swayAngle) * s.dist;
        this._drawSeed(ctx, sx, sy, s, appear * 0.6, false);
      } else {
        // update flight
        s.floatOsc += 0.02;
        s.x += s.vx + Math.sin(s.floatOsc) * 0.15;
        s.y += s.vy - 0.1; // gentle upward drift
        s.vy *= 0.998;
        s.vx *= 0.999;

        // trail
        s.trail.push({ x: s.x, y: s.y });
        if (s.trail.length > 10) s.trail.shift();

        // fade by distance from center
        const dx = s.x - headX;
        const dy = s.y - headCY;
        const distFromCenter = Math.sqrt(dx * dx + dy * dy);
        const maxDist = Math.max(w, h) * 0.5;
        const fadeAlpha = Math.max(0, 1 - distFromCenter / maxDist);

        if (fadeAlpha > 0.01) {
          // draw trail
          if (s.trail.length > 2) {
            ctx.globalAlpha = appear * fadeAlpha * 0.15;
            ctx.strokeStyle = '#fceabb';
            ctx.lineWidth = 0.5;
            ctx.beginPath();
            ctx.moveTo(s.trail[0].x, s.trail[0].y);
            for (let i = 1; i < s.trail.length; i++) {
              ctx.lineTo(s.trail[i].x, s.trail[i].y);
            }
            ctx.stroke();
          }
          this._drawSeed(ctx, s.x, s.y, s, appear * fadeAlpha * 0.8, true);
        }
      }
    }

    ctx.restore();
  }

  _drawSeed(ctx, x, y, seed, alpha, flying) {
    if (alpha < 0.01) return;
    ctx.save();
    ctx.globalAlpha = alpha;

    // filament
    ctx.strokeStyle = '#fdf0d5';
    ctx.lineWidth = 0.8;
    const filLen = flying ? 10 : 6;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x, y - filLen);
    ctx.stroke();

    // parachute spokes
    ctx.strokeStyle = 'rgba(252,234,187,0.6)';
    ctx.lineWidth = 0.4;
    const spokeLen = flying ? 7 : 4;
    for (let i = 0; i < seed.parachuteSpokes; i++) {
      const a = -Math.PI * 0.15 + (Math.PI * 0.3 / (seed.parachuteSpokes - 1)) * i + (-Math.PI / 2);
      ctx.beginPath();
      ctx.moveTo(x, y - filLen);
      ctx.lineTo(x + Math.cos(a) * spokeLen, y - filLen + Math.sin(a) * spokeLen);
      ctx.stroke();
    }

    // tiny glow dot at base
    ctx.fillStyle = '#fceabb';
    ctx.shadowColor = '#fceabb';
    ctx.shadowBlur = 4;
    ctx.beginPath();
    ctx.arc(x, y, 1, 0, TAU);
    ctx.fill();
    ctx.shadowBlur = 0;

    ctx.restore();
  }
}
