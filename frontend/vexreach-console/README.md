# VEXReach Console (`vexreach-console`)

An operator console for the VEXReach FastAPI v1 backend (`apps/api`). It is a separate app from
the marketing site in `frontend/vexreach-web/`.

| Page | Backend endpoints |
|------|-------------------|
| `/`: backend health, readiness, integrations, assessment list (filter by scan status, paginated) | `/healthz`, `/readyz`, `/api/v1/integrations`, `/api/v1/assessments` |
| `/assessments/{id}`: findings, with each assertion (dependency, candidate symbol, static path, runtime) shown separately and filterable by severity, reachability and OpenVEX status | `/api/v1/assessments/{id}`, `…/vulnerabilities` |
| Dependencies tab (filter by ecosystem and scope) | `…/dependencies` |
| OpenVEX tab, with JSON download at `/assessments/{id}/openvex.json` | `…/openvex` |
| Reachability, Attack paths, Risk, Policy evaluation and OpenVEX history tabs (raw JSON) | `…/reachability`, `…/attack-paths`, `…/risk`, `…/policy-evaluation`, `…/history` |
| Evidence tab: artifact SHA-256 hashes and provenance | `…/evidence` |
| `/new` → `/jobs/{id}`: start an async assessment and follow its job (**off by default**) | `POST /api/v1/assessments`, `/api/v1/jobs/{id}` |

The console only displays verdicts. OpenVEX status always comes from the backend's deterministic
policy (`packages/core/policies/vex_policy.py`), and the console never computes or changes one.

## How it connects

Every page is rendered on the Next.js server, and that server calls FastAPI directly. The browser
never talks to the API, so no CORS setup is needed, and the backend URL and tokens stay in the
server environment. Nothing uses `NEXT_PUBLIC_`. Backend calls have an 8 s timeout and a 5 MB
response limit, and they refuse redirects. Route ids are checked against
`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`, and filter values against fixed allowlists, before any
request is made.

## Run locally

```bash
# 1. Backend (repository root)
python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000

# 2. Console
cd frontend/vexreach-console
cp .env.example .env.local      # then edit
npm install
npm run dev                     # http://localhost:3002
```

| Variable | Purpose |
|----------|---------|
| `VEXREACH_API_BASE_URL` | Backend origin, e.g. `http://127.0.0.1:8000`. If it is unset, pages say "VEXREACH_API_BASE_URL is not set". |
| `VEXREACH_API_TOKEN` | Viewer-role key for all reads. Needed only when the backend has `VEXREACH_API_AUTH_ENABLED=true`. |
| `VEXREACH_CONSOLE_ENABLE_WRITES` | Set to `true` to enable "New assessment". Any other value keeps the console read-only. |
| `VEXREACH_CONSOLE_OPERATOR_TOKEN` | Operator-role key, used only for write actions and only when writes are enabled. |
| `VEXREACH_CONSOLE_ALLOWED_HOSTS` | Extra hostnames the console answers to (comma-separated, no ports). localhost, 127.0.0.1, ::1 and Vercel's deployment hostnames are always allowed. Any other Host gets 421. `*` turns the check off. |

`npm run dev` and `npm start` listen on 127.0.0.1 only. The console also refuses requests whose
`Host` header isn't on its allowlist, which stops a malicious web page from driving a local console
through DNS rebinding. It sends `X-Frame-Options: DENY` so other sites can't embed it in a frame.

Enabling writes lets **anyone who can reach the console** start scans of paths on the backend
host. The console has no login of its own, so enable writes only where access to the console is
already restricted (localhost, a private network, or an authenticating proxy). The server action
checks the flag itself, so a forged POST is refused even when the form is hidden.

## Verify

```bash
npm run typecheck
npm run build
```

## Container

```bash
docker build -t vexreach-console:local frontend/vexreach-console
docker run --rm --read-only --tmpfs /tmp --tmpfs /app/.next/cache:uid=10001 --cap-drop ALL \
  -p 127.0.0.1:3002:3000 \
  -e VEXREACH_API_BASE_URL=http://<api-host>:8000 -e VEXREACH_API_TOKEN=<viewer key> \
  vexreach-console:local
```

The image runs as uid 10001 with root-owned application files. Its `HEALTHCHECK` calls `/livez`,
which reports on this web server only and never contacts the backend. With compose:
`docker compose -f deploy/docker/docker-compose.yml --profile console up --build`.

## Limitations

- The console has no user authentication of its own. Access control is the deployer's job (see
  above).
- The Evidence tab shows the backend's evidence directory path, because the API returns it.
  Error messages from the backend have file paths removed.
- Reachability, attack-path, risk, policy and history data are shown as raw JSON, not visualised.
- The Railway deployment manifest (`deploy/railway/deployment-manifest.json`) does not list this
  app yet.
