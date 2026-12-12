/**
 * Iris — progress 0.62 → 0.72
 * Concentric rings contract inward to a point of light.
 */

const TAU = Math.PI * 2;
const RING_COUNT = 7;

export class Iris {
  constructor() {
    this.rings = [];
    for (let i = 0; i < RING_COUNT; i++) {
      this.rings.push({
        baseRadius: 100 + i * 30,
        stagger: i * 0.1,
        lineWidth: 1.5 - i * 0.1,
      });
    }
  }

  draw(ctx, progress, w, h) {
    if (progress < 0.60 || progress > 0.78) return;

    const irisStart = 0.62;
    const irisEnd = 0.72;
    const t = Math.max(0, Math.min((progress - irisStart) / (irisEnd - irisStart), 1));

    const cx = w * 0.52;
    const cy = h * 0.35;

    // fade in/out
    let alpha = 1;
    if (progress < 0.62) alpha = Math.max(0, (progress - 0.60) / 0.02);
    if (progress > 0.72) alpha = Math.max(0, 1 - (progress - 0.72) / 0.06);

    ctx.save();
    ctx.globalAlpha = alpha;

    // --- rings ---
    for (const r of this.rings) {
      const rt = Math.max(0, Math.min((t * (1 + r.stagger * 0.3) - r.stagger * 0.08), 1));
      const radius = r.baseRadius * (1 - rt * 0.95); // contract to ~5% of original

      if (radius < 0.5) continue;

      ctx.strokeStyle = `rgba(253,240,213,${0.3 + rt * 0.3})`;
      ctx.lineWidth = r.lineWidth;
      ctx.shadowColor = '#fceabb';
      ctx.shadowBlur = 8;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, TAU);
      ctx.stroke();
    }
    ctx.shadowBlur = 0;

    // --- central point of light (grows as rings converge) ---
    const pointAlpha = t;
    if (pointAlpha > 0.1) {
      ctx.globalAlpha = alpha * pointAlpha;
      ctx.fillStyle = '#fceabb';
      ctx.shadowColor = '#fceabb';
      ctx.shadowBlur = 30 * pointAlpha;
      ctx.beginPath();
      ctx.arc(cx, cy, 2 + pointAlpha * 4, 0, TAU);
      ctx.fill();
      ctx.shadowBlur = 0;
    }

    ctx.restore();
  }
}
