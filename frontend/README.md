# Frontends

Every web frontend in this repository lives here. Each app is self-contained: it has its own
`package.json`, lockfile and README, and it shares no code with the other apps.

| App | What it is | Stack | Dev port | Talks to |
|-----|------------|-------|----------|----------|
| [`vexreach-console/`](vexreach-console/README.md) | Operator console: assessments, findings, dependencies, OpenVEX and evidence; can optionally start assessments | Next.js | 3002 | VEXReach API (server-side only) |
| [`vexreach-web/`](vexreach-web/README.md) | VEXReach product site with a live read-only integration panel | Next.js | 3000 | VEXReach API, through its own read-only proxy |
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

Deployment wiring for these apps lives outside this folder:

- CI image builds: the `frontend-images` matrix in `.github/workflows/ci.yml`. The `relay-site`
  build runs in `.github/workflows/private-relay.yml`.
- Local containers: `deploy/docker/docker-compose.yml`, profiles `web` and `console`.
- Railway: `deploy/railway/deployment-manifest.json`. Each service's root directory is
  `/frontend/<app>`.
