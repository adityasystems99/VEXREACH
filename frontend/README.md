# Frontends

Every web frontend in this repository lives here. Each app is self-contained: it has its own
`package.json`, lockfile and README, and it shares no code with the other apps.

| App | What it is | Stack | Dev port | Talks to |
|-----|------------|-------|----------|----------|
| [`vexreach-console/`](vexreach-console/README.md) | Operator console: overview dashboard, assessments, findings, dependencies, OpenVEX and evidence; can optionally start assessments | Next.js | 3002 | VEXReach API (server-side only) |
| [`vexreach-web/`](vexreach-web/README.md) | Dayzero student-to-team portal with a Proof of Work profile demo | Next.js | 3000 | Configurable portal API or local mock data |
| [`relay-web/`](relay-web/README.md) | Private Relay launch and scroll experience | Next.js | 3001 | Prometheus (optional) |
| [`relay-site/`](relay-site/) | Private Relay static page | Vite | 5173 | — |
| [`relay-launch/`](relay-launch/README.md) | Private Relay scroll-driven launch page | Vite | 5173 | — |

The two Vite apps both default to port 5173. If you run them together, Vite moves the second
one to the next free port.

```bash
cd frontend/<app>
npm ci
npm run dev
```

## Deploying on Vercel

Each app is its own Vercel project, imported from this repository.

- **Root Directory:** `frontend/<app>`, for example `frontend/vexreach-web`. This is the only
  setting the folder layout affects. Vercel auto-detects the framework: Next.js for the console,
  `vexreach-web` and `relay-web`, and Vite for `relay-site` and `relay-launch` (output `dist`).
- **Environment variables** go in Project → Settings → Environment Variables. The app servers read
  them at runtime, so nothing is inlined into the browser bundle unless it starts with
  `NEXT_PUBLIC_`.

| Project | Variables |
|---------|-----------|
| `vexreach-console` | **`VEXREACH_CONSOLE_ACCESS_KEY`** = a long random key (16+ characters, e.g. `openssl rand -base64 32`); without it the deployed console stays locked. `VEXREACH_API_BASE_URL` = the public API URL, e.g. `https://<api>.up.railway.app`; `VEXREACH_API_TOKEN` = a viewer-role key (needed only when the API has auth enabled). Keep `VEXREACH_CONSOLE_ENABLE_WRITES` unset unless everyone who has the key may start scans. If you add a custom domain, list it in `VEXREACH_CONSOLE_ALLOWED_HOSTS`. The `*.vercel.app` deployment hostnames are allowed automatically. |
| `vexreach-web` | `NEXT_PUBLIC_USE_MOCKS=true` for preview, or `false` plus `NEXT_PUBLIC_API_URL` for the live portal API |
| `relay-web` | optional `RELAY_PROMETHEUS_URL`; optional `NEXT_PUBLIC_PROTOCOL_*` and `NEXT_PUBLIC_RELAY_API_BASE_URL` (build-time, public) |

The operator console calls VEXReach server-to-server. The Dayzero portal calls its configured
API from the browser in live mode, so allow the exact Vercel origin in that API's CORS policy.

Other deployment wiring for these apps lives outside this folder:

- CI image builds: the `frontend-images` matrix in `.github/workflows/ci.yml`. The `relay-site`
  build runs in `.github/workflows/private-relay.yml`.
- Local containers: `deploy/docker/docker-compose.yml`, profiles `web` and `console`.
- Railway: `deploy/railway/deployment-manifest.json` lists `vexreach-web`, `relay-web`, `relay-site`
  and `relay-launch` with root directory `/frontend/<app>`. `vexreach-console` has no Railway entry.
