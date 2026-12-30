# VEXReach Console (`vexreach-console`)

An operator console for the VEXReach FastAPI v1 backend (`apps/api`). It is a separate app from
the marketing site in `frontend/vexreach-web/`.

| Page | Backend endpoints |
|------|-------------------|
| `/`: overview dashboard (see [Dashboard](#dashboard)): backend status, key figures, scan outcomes, pipeline coverage, readiness, integrations, and the assessment list (filter by scan status, paginated) | `/healthz`, `/readyz`, `/api/v1/integrations`, `/api/v1/assessments` |
| `/assessments/{id}` (see [Assessment page](#assessment-page)): scan header, key figures, OpenVEX / severity / reachability breakdowns, and the findings table, with each assertion (dependency, candidate symbol, static path, runtime) shown separately and filterable by severity, reachability and OpenVEX status | `/api/v1/assessments/{id}`, `…/vulnerabilities` |
| Dependencies tab (filter by ecosystem and scope) | `…/dependencies` |
| OpenVEX tab, with JSON download at `/assessments/{id}/openvex.json` | `…/openvex` |
| Reachability, Attack paths, Risk, Policy evaluation and OpenVEX history tabs (raw JSON) | `…/reachability`, `…/attack-paths`, `…/risk`, `…/policy-evaluation`, `…/history` |
| Evidence tab: artifact SHA-256 hashes and provenance | `…/evidence` |
| `/new` → `/jobs/{id}`: start an async assessment and follow its job (**off by default**) | `POST /api/v1/assessments`, `/api/v1/jobs/{id}` |
| `/login`: sign-in with the console access key, over an animated WebGL "neural" scene | none |

The console only displays verdicts. OpenVEX status always comes from the backend's deterministic
policy (`packages/core/policies/vex_policy.py`), and the console never computes or changes one.

## Assessment page

`/assessments/{id}` uses the same neural theme as the dashboard: the brain in the header
takes its colour from the scan status, and the tabs sit below the figures.

- **Header**: target, id, scan and SBOM status, start time and duration, which pipeline
  stages ran (a stage counts as run when the assessment holds its result), and the scan's
  errors and warnings (file paths masked).
- **Key figures**: vulnerability matches, packages, and how many findings the backend's
  policy marked *affected* and *under investigation*.
- **Breakdowns**: OpenVEX status (a segmented bar with legend and table view), severity and
  reachability state (a meter per value). Every value is printed.
- **Tabs**: findings, dependencies, OpenVEX, the raw JSON tabs, and evidence. A stage tab
  for a stage that has not run says so ("No risk data") instead of showing an error.

The breakdowns count the findings the backend returns, read 500 at a time, up to 2,000. For
more than that, they say "first 2,000 of N" and the counts that depend on the sample show a
lower bound (≥). A failed scan has no finding data and shows a dash; a scan that did not
complete shows lower bounds. A value the console does not recognise is counted as "other", a
missing one as "No statement" or "not analysed", and neither is folded into a known status.
All of these are counts of what the backend decided: none is, or changes, an OpenVEX verdict.
The figure logic is in `src/lib/assessment.ts` (pure functions, unit-tested with `npm test`).

## Dashboard

The overview page uses the same dark "neural" theme as the sign-in page.

- **Status chips** for backend, readiness and integrations. An original Canvas2D rocket
  constellation visual in the hero pairs a violet human marker with a small health indicator:
  violet when ready, amber when degraded, rose when the backend can't be reached.
- **Key figures**: number of assessments (and how many started in the last 7 days), the
  latest assessment, the vulnerability matches of the latest completed scan with a trend of
  the last 12 completed scans, and the share of complete SBOMs. Failed and partial scans are
  left out of the matches: a failed scan stores no vulnerabilities, so its 0 means "no data".
- **Scan outcomes** (completed / partial / failed as a segmented bar; the legend gives each
  count and share, and there is a table view), the latest scans that did not complete, and
  **pipeline coverage**: how many assessments reached intelligence, reachability, attack
  paths, risk and OpenVEX.
- **Backend and integrations** cards, then the **assessment table**.

The figures come from the newest 200 assessments, which is the most the API returns in one
page. When the backend holds more, cards say "newest 200 of N", and "last 7 days" shows
"200+" if all 200 are that recent. Every figure is a count of what the backend reported.
None of them is, or changes, an OpenVEX verdict. Percentages never round to 100% for a part
that is not the whole, or to 0% for one that is not empty. If the backend is unreachable, the
page shows one error instead of an error in every card. The readiness check
`auth_configured` is labelled "Auth settings valid": the backend reports it as true when API
auth is off, as well as when it is on with keys set.

The figure logic is in `src/lib/dashboard.ts` (pure functions, unit-tested with `npm test`).
Status colours always come with an icon and a label. No value is shown only on hover: the
bar's values are in its legend and table, and the trend's values are in its accessible name.
The trend is one keyboard stop: the arrow keys, Home and End read each point, and Escape
clears the readout. Under `prefers-reduced-motion`, animations stop and the scene renders
still frames.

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

The sign-in and assessment pages draw a particle brain, a drifting constellation network and
orbit rings with three.js. The dashboard's original rocket constellation is a separate Canvas2D
illustration. Both are decorative and make no requests; the dashboard canvas caps device pixel
ratio at 2, pauses outside its visible area, and draws one still frame under
`prefers-reduced-motion`. The sign-in and assessment scene falls back to a CSS backdrop without
WebGL. On the sign-in page, the brain parts around the pointer, and the scene tilts with it (or
with device tilt on phones). Typing fires synapse pulses, and a wrong key flashes the brain rose.

With `next start` on `127.0.0.1`, Next.js rewrites middleware redirects to `localhost`. Open the
console at `http://localhost:3002` so the session cookie stays on one host. Real hostnames
(Vercel, custom domains) are kept as they are.

## Verify

```bash
npm run typecheck
npm test            # node:test unit tests: dashboard and assessment figures, path masking (Node 23.6+ or 22.18+; no dependencies)
npm run build
```

The container build runs `npm test` before `npm run build`, so a failing test fails the image.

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
- Paths the API returns as data are shown as they are: target paths (assessment table and
  header, job page), the Evidence tab's evidence directory, and everything in the raw JSON tabs.
- Other messages from the backend (errors, a failed job's error, integration requirements) have
  absolute file paths masked: a quoted path whole (up to ": " if the message goes on inside the
  quotes), an unquoted Windows path through its last backslash, and an unquoted path with
  forward slashes up to its first space or quote. So a name with a space can still partly show
  in an unquoted path: after the last backslash on Windows (`C:\Users\Jane Doe` shows `Doe`), or
  after the first space with forward slashes (`/home/Jane Doe/x` shows `Doe/x`). A later
  backslash on the same line can extend the mask over text between. One-segment paths (`/data`)
  and relative paths are not masked; URLs with a path are masked like paths (`https:/[path]`).
- Reachability, attack-path, risk, policy and history data are shown as raw JSON, not visualised.
- Assessment-page breakdowns read at most 2,000 findings. Beyond that they are a labelled sample.
- Dashboard figures cover at most the newest 200 assessments (the API's page-size limit).
  Older assessments count toward the total but not toward the breakdowns.
- The Railway deployment manifest (`deploy/railway/deployment-manifest.json`) does not list this
  app yet.
