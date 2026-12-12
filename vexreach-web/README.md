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
Start the VEXReach REST backend (from repository root):
```bash
.\.venv\Scripts\python.exe -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000
```
Ensure `vexreach-web/.env.local` has:
```env
NEXT_PUBLIC_VEXREACH_API_BASE_URL=http://127.0.0.1:8000
```
Then run `npm run dev` inside `vexreach-web/` and open `http://localhost:3000` (`#integration` displays live backend `/healthz`, `/api/v1/integrations`, and `/api/v1/assessments`).

## Verification Commands
```bash
npm run typecheck
npm run build
```
