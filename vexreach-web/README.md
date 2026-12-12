# VEXReach Web Experience (`vexreach-web`)

Isolated Next.js + TypeScript + Tailwind CSS + Framer Motion + GSAP ScrollTrigger cybersecurity product frontend for **VEXReach**, featuring live integration with VEXReach's FastAPI v1 backend and standalone simulated fallback mode.

## Setup & Execution

### 1. Standalone Mode (No Backend Required)
```bash
cd vexreach-web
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
In `vexreach-web/.env.local` (see `.env.example`):
```env
VEXREACH_API_BASE_URL=http://127.0.0.1:8000
# Only if the backend runs with VEXREACH_API_AUTH_ENABLED=true; use a viewer-role token.
VEXREACH_API_TOKEN=
```
Then run `npm run dev` inside `vexreach-web/` and open `http://localhost:3000`. The `#integration`
section shows live `/healthz`, `/api/v1/integrations` and `/api/v1/assessments` data, or falls back to
the labelled simulated mode when no backend is configured or reachable.

## Verification Commands
```bash
npm run typecheck
npm run build
```
