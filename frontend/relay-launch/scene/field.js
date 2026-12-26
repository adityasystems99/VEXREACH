/**
 * Night field — progress 0.06 → 0.30
 * Dark background, grass silhouettes, advancing fire front, drifting embers.
 */
export class Field {
  constructor() {
    this.grassBlades = [];
    this.embers = [];
    this.emberPool = 100;
    this.initialized = false;
  }

  _init(w, h) {
    this.initialized = true;
    // generate grass blades
    this.grassBlades = [];
    const count = Math.max(18, Math.round(w / 60));
    for (let i = 0; i < count; i++) {
      this.grassBlades.push({
        x: (i / count) * w + (Math.random() - 0.5) * (w / count) * 0.8,
        height: h * (0.08 + Math.random() * 0.14),
        curve: (Math.random() - 0.5) * 30,
        width: 1 + Math.random() * 1.5,
      });
    }
    // init ember pool
    this.embers = [];
    for (let i = 0; i < this.emberPool; i++) {
      this.embers.push(this._newEmber(w, h, Math.random()));
    }
  }

  _newEmber(w, h, fireX) {
    return {
      x: fireX * w + (Math.random() - 0.5) * 40,
      y: h - Math.random() * h * 0.4,
      vx: (Math.random() - 0.5) * 0.3,
      vy: -(0.4 + Math.random() * 1.2),
      life: 0,
      maxLife: 60 + Math.random() * 100,
      size: 1 + Math.random() * 2,
    };
  }

  draw(ctx, progress, w, h) {
    if (progress > 0.35) return;

    if (!this.initialized || this._lastW !== w) {
      this._lastW = w;
      this._init(w, h);
    }

    // --- background gradient ---
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, '#05070f');
    grad.addColorStop(0.6, '#080a14');
    grad.addColorStop(1, '#0a0c10');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, h);

    // --- fire front ---
    const fireStart = 0.08;
    const fireEnd = 0.22;
    const fireProgress = Math.max(0, Math.min((progress - fireStart) / (fireEnd - fireStart), 1));
    const fireX = fireProgress * w;

    if (fireProgress > 0) {
      // glow band
      const fireGrad = ctx.createLinearGradient(fireX - 60, 0, fireX + 10, 0);
      fireGrad.addColorStop(0, 'rgba(232,163,58,0)');
      fireGrad.addColorStop(0.5, 'rgba(232,163,58,0.08)');
      fireGrad.addColorStop(0.85, 'rgba(232,163,58,0.25)');
      fireGrad.addColorStop(1, 'rgba(232,163,58,0.04)');
      ctx.fillStyle = fireGrad;
      ctx.fillRect(Math.max(0, fireX - 60), h * 0.5, 70, h * 0.5);

      // fire line
      ctx.save();
      ctx.strokeStyle = '#e8a33a';
      ctx.lineWidth = 2;
      ctx.shadowColor = '#e8a33a';
      ctx.shadowBlur = 18;
      ctx.globalAlpha = 0.7 + fireProgress * 0.3;
      ctx.beginPath();
      ctx.moveTo(fireX, h * 0.55);
      ctx.lineTo(fireX, h);
      ctx.stroke();
      ctx.shadowBlur = 0;
      ctx.restore();
    }

    // --- grass silhouettes ---
    const fieldAlpha = Math.min(1, Math.max(0, (progress - 0.06) / 0.04));
    if (fieldAlpha > 0) {
      ctx.save();
      ctx.globalAlpha = fieldAlpha * 0.7;
      for (const b of this.grassBlades) {
        const burned = fireProgress > 0 && b.x < fireX - 10;
        ctx.strokeStyle = burned ? 'rgba(80,40,10,0.4)' : 'rgba(30,60,30,0.6)';
        ctx.lineWidth = b.width;
        ctx.beginPath();
        ctx.moveTo(b.x, h);
        ctx.quadraticCurveTo(b.x + b.curve, h - b.height * 0.6, b.x + b.curve * 0.4, h - b.height);
        ctx.stroke();
      }
      ctx.restore();
    }

    // --- embers ---
    if (fireProgress > 0) {
      ctx.save();
      ctx.globalCompositeOperation = 'lighter';
      for (const e of this.embers) {
        e.x += e.vx;
        e.y += e.vy;
        e.life++;
        if (e.life > e.maxLife || e.y < 0) {
          Object.assign(e, this._newEmber(w, h, fireProgress));
        }
        const lifeRatio = 1 - e.life / e.maxLife;
        ctx.globalAlpha = lifeRatio * 0.8;
        ctx.fillStyle = '#e8a33a';
        ctx.shadowColor = '#e8a33a';
        ctx.shadowBlur = 6;
        ctx.beginPath();
        ctx.arc(e.x, e.y, e.size * lifeRatio, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.shadowBlur = 0;
      ctx.globalCompositeOperation = 'source-over';
      ctx.restore();
    }
  }
}
