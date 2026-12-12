# Private Relay Launch Page

A scroll-driven cinematic launch page for a private-relay protocol, built with Vite, vanilla JS, GSAP ScrollTrigger, and 2D Canvas.

## Run

```bash
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173).

## Edit copy

The six copy blocks live in `index.html` inside `.copy-block` elements.
Bracketed placeholder text (`[…]`) is meant to be replaced with your own messaging.

## Build

```bash
npm run build
```

Output goes to `dist/`.

## Structure

```
relay-launch/
├── index.html          Page shell, fonts, copy blocks
├── style.css           Layout, typography, reduced-motion & mobile
├── main.js             Entry: GSAP timeline, render loop, copy fades
├── scene/
│   ├── keyhole.js      Circular mask reveal (0–8%)
│   ├── field.js        Night field, grass, fire front, embers (8–30%)
│   ├── dandelion.js    Stem, head, sway, seed release (15–50%)
│   ├── bloom.js        Flower petals opening (50–62%)
│   ├── iris.js         Concentric rings contracting (62–72%)
│   └── readouts.js     Flying data labels (50–80%)
├── package.json
├── vite.config.js
└── README.md
```

## Accessibility

- `prefers-reduced-motion: reduce` — canvas hidden, copy displayed as a static vertical scroll.
- Mobile-responsive down to 390px viewport.
