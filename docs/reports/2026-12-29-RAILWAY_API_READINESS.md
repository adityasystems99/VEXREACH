# Railway API deployment readiness (2026-12-29)

Status: **IMPLEMENTED AND VERIFIED locally in Docker; Railway deployment pending.**
No Railway service, domain, volume, or GitHub integration was changed from this checkout.

## What changed

The Railway API image now installs Python runtime dependencies from the hash-locked
`requirements/runtime.lock`, includes the pinned Trivy CLI and the Go reachability
worker, enables API-key authentication by default, and has a `/healthz` container
health check. Its entrypoint prepares the `/data` volume and then drops the API
process to UID 10001. The Railway manifest documents these requirements, and CI
builds and smoke-tests this image, including authentication and volume persistence.

The API is public-facing only when deployed with Railway ingress. Create API keys
in Railway variables; never commit them. For a minimal demo, a `viewer` token is
sufficient for read-only endpoints. Use an `operator` token only when you intend
to call assessment-creation endpoints.

## Railway setup

1. Connect the repository `adityasystems99/VEXREACH` and select branch `master`.
   Set the root directory to `/` and the Dockerfile path to `Dockerfile.api`.
2. Attach a persistent volume at `/data` before the first deployment.
3. Configure `VEXREACH_API_KEYS` as comma-separated `<generated-token>:<role>`
   entries. Generate tokens locally with
   `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
   `VEXREACH_API_AUTH_ENABLED=true`, production mode, the database path, and the
   evidence output path have secure image defaults; the manifest lists them for
   explicit configuration if desired.
4. After deployment, check `/healthz` and `/readyz`. Test protected routes with
   a valid bearer token; do not expose admin tokens to a browser.

The API accepts an assessment `target_path` that must exist on the server. This
deployment does not provide source upload or arbitrary GitHub repository
checkout, so it is not yet a hosted scanner for visitors' local repositories.

## Branch-loading screenshot

`git ls-remote --heads origin` succeeded and returned `refs/heads/master` (and
the other remote branches). This does not reproduce a repository branching
problem. `gh auth status` exited 4 and reported that GitHub CLI is not logged in; that is
separate from the public Git remote check. A hosting dashboard that cannot load
branches must be repaired in its GitHub integration: verify the GitHub App has
access to `adityasystems99/VEXREACH`, then reconnect/re-authorize the repository
and reselect `master`. Changing application code cannot repair provider-side
GitHub App permissions.

## Local verification

| Command/check | Result |
|---|---|
| `docker build -f Dockerfile.api -t vexreach-api:railway-readiness-20261229-002 .` | exit 0 |
| `python -m pytest -q tests\unit\test_deployment_manifest.py tests\integration\test_readiness.py` | exit 0; 15 passed |
| `uvx ruff==0.17.7 check docker-entrypoint.py tests\unit\test_deployment_manifest.py` | exit 0; all checks passed |
| `docker run --rm --entrypoint sh vexreach-api:railway-readiness-20261229-002 -c 'command -v trivy && trivy --version && test -x /usr/local/bin/vexreach-go-analyze'` | exit 0; Trivy 0.70.0 and executable Go analyzer present |
| `docker run --rm --entrypoint /usr/local/bin/vexreach-go-analyze vexreach-api:railway-readiness-20261229-002 --target /app/packages/core/analysis/go_worker` | exit 0; six Go files parsed, zero failures |
| Temporary-volume Docker smoke test | exit 0; dynamic `PORT`, `/healthz`, Docker health status `healthy`, `/readyz`, auth 401/200, UID 10001, ownership repair of root-owned volume data, and persistence across container restart passed |
| `python -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml', encoding='utf-8')); print('CI workflow YAML parsed')"` | exit 0 |

Railway-side deployment and live endpoint verification remain pending.
