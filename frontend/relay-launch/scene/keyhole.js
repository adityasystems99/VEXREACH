/**
 * Keyhole — progress 0 → 0.08
 * Black overlay with circular cutout that widens to reveal the scene.
 * Overlay opacity fades to 0 by progress 0.12.
 */
export class Keyhole {
  draw(ctx, progress, w, h) {
    if (progress > 0.14) return; // nothing to draw once fully open

    // --- mask radius ---
    const openEnd = 0.08;
    const maxR = Math.hypot(w, h) * 0.55;
    const t = Math.min(progress / openEnd, 1);
    // easeOutQuad
    const ease = t * (2 - t);
    const radius = ease * maxR;

    // --- overlay opacity ---
    let alpha = 1;
    if (progress > openEnd) {
      alpha = 1 - Math.min((progress - openEnd) / 0.04, 1); // fade 0.08→0.12
    }
    if (alpha <= 0) return;

    const cx = w / 2;
    const cy = h / 2;

    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.fillStyle = '#050508';

    ctx.beginPath();
    // full rect
    ctx.rect(0, 0, w, h);
    // circular cutout (counter-clockwise = subtract via evenodd)
    ctx.arc(cx, cy, Math.max(radius, 0.5), 0, Math.PI * 2, true);
    ctx.fill('evenodd');

    // subtle glow ring on the edge
    if (radius > 2) {
      ctx.globalAlpha = alpha * 0.35;
      ctx.strokeStyle = '#e8a33a';
      ctx.lineWidth = 1.5;
      ctx.shadowColor = '#e8a33a';
      ctx.shadowBlur = 20;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();
      ctx.shadowBlur = 0;
    }
    ctx.restore();
  }
}
