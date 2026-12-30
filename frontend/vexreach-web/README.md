# VEXReach Web Experience (`vexreach-web`)

Isolated Next.js + TypeScript + Tailwind CSS + Framer Motion + GSAP ScrollTrigger cybersecurity product frontend for **VEXReach**, featuring live integration with VEXReach's FastAPI v1 backend and standalone simulated fallback mode.

## Setup & Execution

### 1. Standalone Mode (No Backend Required)
```bash
cd frontend/vexreach-web
npm install
npm run dev
```

### 2. Full Localhost Integration (Frontend + FastAPI Backend)
The browser never calls the API directly. It calls this app's own read-only proxy,
`/api/vexreach/*` ([route](./src/app/api/vexreach/[...path]/route.ts)), which forwards an
allowlist of GET endpoints (`/healthz`, `/api/v1/integrations`, `/api/v1/assessments`,
`/api/v1/assessments/{id}/vulnerabilities`) to FastAPI. So no CORS setup is needed, and an API
token stays on the server.

Start the VEXReach REST backend (from repository root):
```bash
.\.venv\Scripts\python.exe -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000
```
In `frontend/vexreach-web/.env.local` (see `.env.example`):
```env
VEXREACH_API_BASE_URL=http://127.0.0.1:8000
# Only if the backend runs with VEXREACH_API_AUTH_ENABLED=true; use a viewer-role token.
VEXREACH_API_TOKEN=
```
Then run `npm run dev` inside `frontend/vexreach-web/` and open `http://localhost:3000`. The `#integration`
section shows live `/healthz`, `/api/v1/integrations` and `/api/v1/assessments` data, or falls back to
the labelled simulated mode when no backend is configured or reachable.

## Verification Commands
```bash
npm run typecheck
npm run build
```

## Container image

`Dockerfile` builds a multi-stage, standalone Next.js image. The runtime image holds only the
traced production dependencies (no devDependencies or TypeScript), runs as uid 10001 with
root-owned read-only application files, and has a `HEALTHCHECK` on the statically prerendered
landing page. That check covers this web server only; backend status is reported by
`/api/vexreach/healthz`.

```bash
docker build -t vexreach-web:local frontend/vexreach-web
docker run --rm --read-only --tmpfs /tmp --tmpfs /app/.next/cache:uid=10001 --cap-drop ALL \
  -p 127.0.0.1:3000:3000 \
  -e VEXREACH_API_BASE_URL=http://<api-host>:8000 \
  -e VEXREACH_API_TOKEN=<viewer-role key> \
  vexreach-web:local
```

| Variable | When | Exposure |
|----------|------|----------|
| `VEXREACH_API_BASE_URL`, `VEXREACH_API_TOKEN` | runtime (`-e`) | server only; the token never enters the browser bundle |
| `NEXT_PUBLIC_VEXREACH_GITHUB_URL`, `..._CONTRIBUTE_URL`, `..._DOCS_URL` | build (`--build-arg`) | inlined into the browser bundle; never put secrets here |

With the API in compose: `docker compose -f deploy/docker/docker-compose.yml --profile web up --build`.
Without `VEXREACH_API_BASE_URL` the proxy answers `503 BACKEND_NOT_CONFIGURED` and the UI runs in
simulated mode. The proxy's `x-vexreach-backend` response header shows browsers the configured
backend origin (no credentials).
