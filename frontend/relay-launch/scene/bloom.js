/**
 * Bloom — progress 0.50 → 0.62
 * A flower opens where the dandelion head was.
 * 12 petals unfold outward with staggered easeOutBack.
 */

const TAU = Math.PI * 2;
const PETAL_COUNT = 12;

function easeOutBack(t) {
  const c = 1.7;
  return 1 + (t - 1) ** 3 + c * (t - 1) ** 2;
}

export class Bloom {
  constructor() {
    this.petals = [];
    for (let i = 0; i < PETAL_COUNT; i++) {
      this.petals.push({
        angle: (i / PETAL_COUNT) * TAU,
        stagger: i * 0.06, // delay per petal
        length: 35 + Math.random() * 15,
        width: 10 + Math.random() * 4,
      });
    }
  }

  draw(ctx, progress, w, h) {
    if (progress < 0.48 || progress > 0.68) return;

    const bloomStart = 0.50;
    const bloomEnd = 0.62;
    const t = Math.max(0, Math.min((progress - bloomStart) / (bloomEnd - bloomStart), 1));

    // position: same as dandelion head center
    const cx = w * 0.52;
    const cy = h * 0.35;

    // fade in/out
    let alpha = 1;
    if (t < 0.1) alpha = t / 0.1;
    if (progress > 0.62) alpha = Math.max(0, 1 - (progress - 0.62) / 0.06);

    ctx.save();
    ctx.globalAlpha = alpha;

    // --- petals ---
    for (const p of this.petals) {
      const pt = Math.max(0, Math.min((t - p.stagger / (PETAL_COUNT * 0.06)) * 1.4, 1));
      if (pt <= 0) continue;

      const openAngle = easeOutBack(pt) * (Math.PI * 0.45); // how far the petal opens
      const petalAngle = p.angle;

      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(petalAngle);

      // gradient fill
      const grad = ctx.createLinearGradient(0, 0, 0, -p.length * pt);
      grad.addColorStop(0, 'rgba(232,163,58,0.7)');
      grad.addColorStop(0.5, 'rgba(252,234,187,0.5)');
      grad.addColorStop(1, 'rgba(253,240,213,0.3)');
      ctx.fillStyle = grad;

      // teardrop shape via bezier
      const len = p.length * pt;
      const halfW = p.width * 0.5 * pt;

      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.bezierCurveTo(
        halfW, -len * 0.3,
        halfW * 0.8, -len * 0.8,
        0, -len
      );
      ctx.bezierCurveTo(
        -halfW * 0.8, -len * 0.8,
        -halfW, -len * 0.3,
        0, 0
      );
      ctx.fill();

      // subtle stroke
      ctx.strokeStyle = 'rgba(252,234,187,0.2)';
      ctx.lineWidth = 0.5;
      ctx.stroke();

      ctx.restore();
    }

    // --- glowing center ---
    ctx.fillStyle = '#fceabb';
    ctx.shadowColor = '#fceabb';
    ctx.shadowBlur = 20;
    ctx.beginPath();
    ctx.arc(cx, cy, 4 + t * 3, 0, TAU);
    ctx.fill();
    ctx.shadowBlur = 0;

    ctx.restore();
  }
}
