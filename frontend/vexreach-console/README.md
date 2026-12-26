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
| `/login`: sign-in with the console access key, over an animated WebGL "neural" scene | none |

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
| `VEXREACH_CONSOLE_ACCESS_KEY` | Shared key that unlocks the console (at least 16 characters; use a long random one, e.g. `openssl rand -base64 32`). See "Sign-in" below. |
| `VEXREACH_CONSOLE_ALLOWED_HOSTS` | Extra hostnames the console answers to (comma-separated, no ports). localhost, 127.0.0.1, ::1 and Vercel's deployment hostnames are always allowed. Any other Host gets 421. `*` turns the check off. |

`npm run dev` and `npm start` listen on 127.0.0.1 only. The console also refuses requests whose
`Host` header isn't on its allowlist, which stops a malicious web page from driving a local console
through DNS rebinding. It sends `X-Frame-Options: DENY` so other sites can't embed it in a frame.

Enabling writes lets **anyone who can use the console** start scans of paths on the backend
host. Enable writes only behind sign-in (below), or where access is already restricted
(localhost, a private network, or an authenticating proxy). The server action checks the flag
itself, so a forged POST is refused even when the form is hidden.

## Sign-in

With `VEXREACH_CONSOLE_ACCESS_KEY` set, every page except `/login` and `/livez` needs a session.

| Situation | Behaviour |
|-----------|-----------|
| Key set, 16+ characters | Sign-in required. Pages redirect to `/login?next=<page>`, and non-GET requests without a session get 401. |
| No key, not on Vercel | Sign-in off, as before. `/login` explains this and links to the console. Fine for a console on your own machine. |
| No key on Vercel, or a key under 16 characters | **Locked** (fail closed). Every page redirects to `/login`, which says which variable to set. |

- A correct key sets `vx_console_session`: `<expiry>.<HMAC-SHA256(key, expiry)>`. It is httpOnly,
  SameSite=Lax, `Secure` on HTTPS, and lasts 12 hours. It contains nothing that reveals the key.
- Changing the key signs everyone out. There is no per-session revocation, and "Sign out" only
  clears the cookie in that browser.
- The key is compared in constant time. After 8 wrong keys from one client address in 10
  minutes, that address is refused, even with the right key, until the window passes. The
  counter lives in one server instance's memory, so on serverless platforms it only slows
  guessing; a long random key is the real protection.
- `next` only accepts same-origin paths (`//host`, `/\host` and absolute URLs become `/`).
- There are no user accounts: everyone shares one key, and the backend still sees only the
  console's viewer (and, with writes on, operator) token.

The sign-in page draws a particle brain, a drifting constellation network and orbit rings with
three.js. It is decorative, makes no requests, loads three.js only on `/login` after first
paint, renders a single still frame under `prefers-reduced-motion`, and falls back to a CSS
backdrop without WebGL. The brain parts around the pointer, and the scene tilts with it (or with
device tilt on phones). Typing fires synapse pulses, and a wrong key flashes the brain rose.

With `next start` on `127.0.0.1`, Next.js rewrites middleware redirects to `localhost`. Open the
console at `http://localhost:3002` so the session cookie stays on one host. Real hostnames
(Vercel, custom domains) are kept as they are.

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

- Sign-in is a single shared key, with no user accounts, roles or audit trail of who signed in.
- The Evidence tab shows the backend's evidence directory path, because the API returns it.
  Error messages from the backend have file paths removed.
- Reachability, attack-path, risk, policy and history data are shown as raw JSON, not visualised.
- The Railway deployment manifest (`deploy/railway/deployment-manifest.json`) does not list this
  app yet.
