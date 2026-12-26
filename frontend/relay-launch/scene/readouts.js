/**
 * Readouts — progress 0.50 → 0.80
 * Data labels detach from bloom/iris center, float outward, fade at edges.
 */

const TAU = Math.PI * 2;
const MAX_READOUTS = 80;

const TEXTS = [
  'hop 1 / 3', 'latency 42 ms', 'relay: EU-west', 'encrypted',
  'hop 2 / 3', 'TTL 12 s', 'relay: US-east', 'sealed',
  'hop 3 / 3', 'delivered', 'latency 89 ms', 'relay: AP-south',
  'key-exchange ok', 'forward-secret', 'route: randomised',
  'node: ephemeral', 'layer 1 stripped', 'layer 2 stripped',
  'layer 3 stripped', 'payload intact', 'exit: verified',
  'rtt 112 ms', 'circuit renewed', 'guard: rotated',
];

export class Readouts {
  constructor() {
    this.particles = [];
    this._spawned = 0;
  }

  draw(ctx, progress, w, h) {
    if (progress < 0.48 || progress > 0.85) return;

    const cx = w * 0.52;
    const cy = h * 0.35;

    const spawnStart = 0.50;
    const spawnEnd = 0.75;

    // spawn new readouts as progress advances
    if (progress >= spawnStart && progress <= spawnEnd) {
      const expected = Math.floor(((progress - spawnStart) / (spawnEnd - spawnStart)) * MAX_READOUTS);
      while (this._spawned < expected && this.particles.length < MAX_READOUTS) {
        const angle = Math.random() * TAU;
        const speed = 0.3 + Math.random() * 0.8;
        this.particles.push({
          text: TEXTS[this._spawned % TEXTS.length],
          x: cx + (Math.random() - 0.5) * 20,
          y: cy + (Math.random() - 0.5) * 20,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed - 0.2,
          spawnProgress: progress,
          life: 0,
          maxLife: 150 + Math.random() * 100,
        });
        this._spawned++;
      }
    }

    if (this.particles.length === 0) return;

    ctx.save();
    ctx.font = '500 10px Inter, IBM Plex Sans, monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';

    const maxDist = Math.max(w, h) * 0.45;

    for (let i = this.particles.length - 1; i >= 0; i--) {
      const p = this.particles[i];
      p.x += p.vx;
      p.y += p.vy;
      p.life++;

      // distance fade
      const dx = p.x - cx;
      const dy = p.y - cy;
      const dist = Math.sqrt(dx * dx + dy * dy);
      const distFade = Math.max(0, 1 - dist / maxDist);

      // age fade
      const ageFade = Math.max(0, 1 - p.life / p.maxLife);

      // overall progress fade (fade out after 0.80)
      let progFade = 1;
      if (progress > 0.78) progFade = Math.max(0, 1 - (progress - 0.78) / 0.07);

      const alpha = distFade * ageFade * progFade * 0.65;

      if (alpha < 0.01 || p.life > p.maxLife) {
        this.particles.splice(i, 1);
        continue;
      }

      ctx.globalAlpha = alpha;
      ctx.fillStyle = '#fdf0d5';
      ctx.fillText(p.text.toUpperCase(), p.x, p.y);
    }

    ctx.restore();

    // reset spawn counter when rewinding
    if (progress < spawnStart) {
      this.particles = [];
      this._spawned = 0;
    }
  }
}
