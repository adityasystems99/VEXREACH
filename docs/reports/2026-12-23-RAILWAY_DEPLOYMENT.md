# Railway deployment: VEXReach API and private-relay demo (2026-12-23)

Status: **IMPLEMENTED AND VERIFIED locally (Docker). Railway-side deployment PENDING** — nothing in
this report was run on Railway. The dashboard steps below are manual.

Machine-readable version of the sections below, covering all six deployable pieces: `deploy/railway/deployment-manifest.json` (kept honest by `tests/unit/test_deployment_manifest.py`).

## 1. Repository changes

| File | Purpose |
|------|---------|
| `Dockerfile.api` | VEXReach FastAPI image with the Trivy CLI (pinned `v0.70.0`, same as CI). SQLite and evidence live under `/data`. |
| `private-relay/railway-start.sh` | Single-container, loopback-only relay demonstration: fresh keys at start, 4 processes, one request through all 3 hops, supervised, clean SIGTERM shutdown. |
| `private-relay/Dockerfile` | Runtime stage copies the script and uses `CMD ["/app/railway-start.sh"]`. The old `ENTRYPOINT ["relay-client","--help"]` was **removed** (an ENTRYPOINT would receive the CMD as arguments). Compose, k8s manifests and CI all set their own entrypoint/command, so they are unaffected. |
| `.gitattributes` | Forces LF for `*.sh`; with `core.autocrlf=true` a CRLF checkout breaks the shebang. |

The `crates/intelligence` workspace member was already present in the Rust Dockerfile's
dependency-caching stage; no change was needed.

## 2. Railway service: `vexreach-api`

Builder Dockerfile, Dockerfile path `Dockerfile.api`, repository root as the root directory.

| Variable | Value |
|----------|-------|
| `VEXREACH_ENVIRONMENT` | `production` |
| `VEXREACH_API_AUTH_ENABLED` | `true` |
| `VEXREACH_API_KEYS` | `<admin-token>:admin,<operator-token>:operator,<viewer-token>:viewer` |
| `VEXREACH_STORAGE_PATH` | `/data/vexreach.db` |
| `VEXREACH_DEFAULT_OUTPUT_DIR` | `/data/assessments` |
| `VEXREACH_API_CORS_ORIGINS` | `["https://your-frontend-origin"]` |

* Generate each token with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Keep them
  in Railway variables only; never commit them.
* `VEXREACH_API_CORS_ORIGINS` is a **JSON list** typed as-is into the Railway variable editor. Do not
  CSV-escape the quotes (`"[""..""]"`). `http://localhost:3000` only helps local development; use the
  deployed frontend's origin in production.
* Add a **Volume** to the service with mount path `/data`. Without it the SQLite database and evidence
  are lost on every redeploy.

## 3. Railway service: `private-relay-demo`

Root directory `/private-relay`, builder Dockerfile, Dockerfile path `Dockerfile`, no public domain and
**no TCP proxy**. Optional variable: `RELAY_LOG_LEVEL` (`error|warn|info|debug`, default `info`).

The demonstration uses the existing local-test loopback configuration. The exit relay may only reach
`127.0.0.1:9000`. It is not for real user traffic.

## 4. Local verification evidence (Docker 29.5.3, 2026-12-23)

Images built with throwaway tags (`private-relay:railway-test`, `vexreach-api:railway-test`); the
`private-relay:v0.1` image and the kind cluster were not touched. All test containers and the test
volume were removed afterwards.

| Check | Result |
|-------|--------|
| Relay image builds (`docker build` in `private-relay/`) | exit 0 |
| Startup: keygen, demo-dest, exit, middle, entry, then one client request | `connection: OK (3-hop ...)`, `outcome: OK (http_status="HTTP/1.1 200 OK")` |
| Container user, published ports | uid 10001, none |
| Request to `127.0.0.1:9001` (loopback, not allowlisted) | `PolicyDenied: destination blocked by exit SSRF policy`, client exit 1 |
| Request to `169.254.169.254` (metadata) | `PolicyDenied: destination blocked by exit SSRF policy`, client exit 1 |
| `docker stop` (SIGTERM) | exit code 0 after 3 s; all four processes logged `STATUS=STOPPED` |
| Key material after shutdown | none left in the container filesystem |
| `kill -9` of relay-middle | container exits 1 (Railway restart policy applies) |
| API image builds (`docker build -f Dockerfile.api .`) | exit 0; `trivy --version` = 0.70.0 |
| `/healthz`, `/readyz` (production, auth on) | 200; storage writable, auth configured |
| `/api/v1/integrations` with no token / viewer / admin | 401 / 200 / 200 |
| CORS preflight from `http://localhost:3000` / `https://evil.example` | allowed / 400 |
| `/data` volume, container replaced | `vexreach.db` and a marker file survived |

## 5. Known limitations (not a completed security review)

* `Dockerfile.api` runs as **root** (needed to write the Railway volume) and installs Python
  dependencies from `pyproject.toml` ranges, not the hash-pinned `requirements/runtime.lock` that
  `deploy/docker/Dockerfile` uses. Moving to the lockfile is the next hardening step.
* The relay client prints its own demo circuit ID to the Railway logs; it is a throwaway loopback
  circuit, but it is client output that this change did not alter.
* The relay demo only proves the path inside one container. It says nothing about multi-host
  behaviour, and an external audit and independent validation remain separate gates.
