# Private Relay Protocol — Launch & Scroll Experience (`relay-web`)

An isolated Next.js + TypeScript + Tailwind CSS + Framer Motion + GSAP ScrollTrigger frontend experience built separately from the VEXReach backend platform.

## Creative & Architectural Highlights
- **Six Coordinated Scenes over One Continuous Camera Move**:
  1. **I · The Keyhole** — Narrow portal aperture opening onto the botanical field (*"Send first. Be seen later."*).
  2. **II · The Night Field** — Full swaying dandelion framed by a slow horizon ember front.
  3. **III · The Release** — Dandelion crown turns gently while casting distinct vector seeds into the night sky.
  4. **IV · The Flower** — Layered luminous petals unfold where the dandelion core stood.
  5. **V · The Iris** — Optical iris gathers in darkness while architectural readings scatter with fading motion trails.
  6. **VI · Become the First Hop** — Quiet closing invitation (*"Be someone else's first hop."*) linking exclusively to real interactive routes.
- **Custom Signature Typography**: Bespoke animated calligraphic SVG **Script S**, Cormorant Garamond editorial headings, and clean Inter technical notes.
- **Reduced Motion & Mobile Ergonomics**: Automatically transitions into a calm static narrative layout under `prefers-reduced-motion: reduce`; GPU-composited transforms and responsive particle counts maintain fluid scrolling across viewports.
- **Standalone Backend Readiness**: Externalized `NEXT_PUBLIC_RELAY_API_BASE_URL` with typed mock adapters in [`src/lib/protocol-api.ts`](./src/lib/protocol-api.ts). Zero backend cluster or LLM keys required.

## Installation & Execution

```bash
cd relay-web
cp .env.example .env.local
npm install
npm run dev
```

Open `http://localhost:3001` (port 3001 so it can run beside `vexreach-web` on 3000).

### Live relay health from the local cluster

`/protocol` reads live relay status from this app's server routes `/api/protocol/health` and
`/api/protocol/stats`, which query the cluster's Prometheus server-side (relay targets up, active
circuits, p50 request time over 15 minutes). Relay metrics carry no client IPs, destinations or payloads.

```powershell
kubectl config use-context kind-private-relay
kubectl -n private-relay port-forward svc/prometheus 9090:9090
# relay-web/.env.local
RELAY_PROMETHEUS_URL=http://127.0.0.1:9090
```
Without `RELAY_PROMETHEUS_URL` the routes answer 503 and the page shows its labelled placeholder values.

### Production Build & Type Verification

```bash
npm run typecheck
npm run build
npm run start
```
