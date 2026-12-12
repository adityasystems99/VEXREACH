# VEXReach Phase 2 engineering report (2026-12-11)

Branch `feat/vexreach-integrated-hardening`. Baseline `8d7fec7` (end of the first hardening
session). Every result below was produced on this host on 2026-12-11. Raw evidence is under
`private-relay/evidence/` (gitignored). Nothing here is an external audit; neither subsystem is
production-ready.

## 1. Executive summary

The previous live validation had used the old `private-relay:v0.1` image, which does not contain
the hardened exit-policy code (the `private_relay_destination_denials_total` symbol is absent
from its `relay-exit` binary). That gap is now closed. The image was rebuilt from the branch,
deployed to `kind-private-relay`, pinned by image ID, and validated live, including exit
destination-denial probes. Supply-chain scans found fixable issues: Debian image CVEs, a reachable
Go standard-library vulnerability, and Python dependency advisories. All were remediated and
rescanned. Signed evidence (DSSE/Ed25519) and runtime-trace identity validation were
implemented with regression tests. Two defects found along the way were fixed: a timing race in
a Rust resilience test, and a Windows line-ending misreport in the new Git probe. Phases D–L
(other than the parts listed in §2) were not started and are reported as DEFERRED.

## 2. Component status

| Component | Status |
|-----------|--------|
| A1 Docker image rebuild (commit-tagged) | IMPLEMENTED AND VERIFIED |
| A2 kind deployment of the new image, pinned by image ID | IMPLEMENTED AND VERIFIED |
| A3 Live E2E incl. destination-denial probes, fail-closed, recovery | IMPLEMENTED AND VERIFIED |
| A3 Live link rekey | IMPLEMENTED — LIVE VERIFICATION PENDING (rekey interval is 3600 s; pods were younger than that; covered by Rust integration test) |
| A3 `address_range` denial live (allowlisted name resolving to a forbidden address) | IMPLEMENTED — LIVE VERIFICATION PENDING (unit/integration tested only) |
| A4 Docker Compose verification | IMPLEMENTED AND VERIFIED |
| A5 Supply-chain scans + remediation | IMPLEMENTED AND VERIFIED (residual unfixed items in §7) |
| A5 RUSTSEC-2026-0620 exemption review | IMPLEMENTED AND VERIFIED (assumptions hold; see §7) |
| B Evidence signing (manifest, DSSE, trust store, CLI) | IMPLEMENTED AND VERIFIED |
| B Dependency-source digests in the manifest | PARTIALLY IMPLEMENTED (slot exists; analyzers do not emit `dependency-sources.json` yet) |
| C Runtime correlation: identity validation, bounds, coverage, policy regression | IMPLEMENTED AND VERIFIED |
| C Sandboxed runtime collection (executing targets) | NOT IMPLEMENTED (deliberately; isolation not available, see `docs/development/RUNTIME_EVIDENCE.md`) |
| D Contextual risk improvements | DEFERRED |
| E Attack-path improvements | DEFERRED |
| F What-if simulator changes | DEFERRED (existing simulator untouched) |
| G Continuous evidence changes | DEFERRED |
| H API/frontend integration | DEFERRED (untracked frontends untouched; ownership not established) |
| I Rust fuzzing / sanitizers | DEFERRED (needs an isolated nightly toolchain; not installed) |
| J Multi-replica verification | DEFERRED |
| K Benchmarks | DEFERRED (no new measurements; none claimed) |
| L CI gates for Go toolchain | IMPLEMENTED — LIVE VERIFICATION PENDING (GitHub Actions not run from here) |
| L Lint classification | PARTIALLY IMPLEMENTED (classified in §8; no bulk fixes) |
| M Gravitas verification | BLOCKED (no Gravitas installation or `stop_gate.py` exists in the repository or `~/.claude`) |

## 3. Commits (baseline `8d7fec7`)

| Commit | Change |
|--------|--------|
| `fe50b4c` | fix(supply-chain): Debian security updates in runtime image, Go toolchain 1.27.5, Python floors, `.gitleaksignore` |
| `b002d21` | test(integration): E2E `-Image` pinning, denial probes; compose image override |
| `8561ff4` | feat(evidence): DSSE/Ed25519 signed manifests, trust store, CLI, policy version |
| `7d48d9d` | feat(runtime): trace identity validation and bounded collection |
| `c689c0f` | test(relay): bounded wait for asynchronous circuit teardown |
| `246aa9e` | fix(evidence): honor analyst line-ending config in dirty detection |
| (this commit) | docs: ADR-007, runtime evidence, report |

## 4. Docker image identity

| Tag | Image ID (local) | containerd ID in kind | Build |
|-----|------------------|-----------------------|-------|
| `private-relay:git-8d7fec7e0113` | `sha256:a480685132e48d21fbe67e023e95c33595a07b5263908d4e84d802ed32d26ef2` | `sha256:3e605d2c37f86e95439869b615a8060453e81b5b27a996c937ae5c11ca7c1963` | exit 0, 53 s |
| `private-relay:git-c689c0f26b46` (deployed now) | `sha256:d88cb4f2b8e2e94aab2e5314d538ea33d118e2e754a6fb4c8b80b1aeda1aaf03` | `sha256:e008170abc4a864666b4115925a5dcbd3f8291be50143273…` | exit 0, 39 s (one earlier attempt failed on a TLS handshake timeout) |

Base images: `rust:1.93.1-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea`,
`debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`,
frontend `docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183`.
Content checks: `relay-entry`, `relay-middle` and `relay-exit` each contain the new metric name
(old `v0.1` exit binary: 0 occurrences). The runtime user is uid 10001. The patched packages are
present (`libc6 2.36-9+deb12u15`, `zlib1g 1:1.2.13.dfsg-1+deb12u1`, `libzstd1 …+deb12u1`,
`libpam0g …+deb12u3`, `util-linux …+deb12u4`).

**Docker Hub root cause.** The daemon reaches registries through Docker Desktop's internal proxy
`http.docker.internal:3128`. That hop dropped TLS handshakes intermittently while direct host
HTTPS (curl) succeeded. The same intermittent failures hit the Go proxy and GitHub during this
session. No TLS or registry setting was weakened. Builds were retried, and Docker Desktop
settings were not changed.

## 5. Kubernetes and Compose evidence

Pre-checks: node Ready (v1.32.2), calico-node and calico-kube-controllers Running, and every
Service has endpoints. All relay Deployments have `runAsNonRoot`, read-only root filesystem,
no privilege escalation, `drop: [ALL]`, CPU/memory limits, readiness and liveness probes, and
`automountServiceAccountToken: false`.

| Run (evidence dir) | Image | Command | Exit | Result |
|--------------------|-------|---------|------|--------|
| `live/20261211T111533Z` | git-8d7fec7e0113 | `validate-live-e2e.ps1 -Image …` | 1 | FAIL: script expected 5 latency observations; the relay correctly records 8 (denials are timed too). Expectation fixed and re-run from scratch |
| `live/20261211T111843Z` | git-8d7fec7e0113 | same | 0 | PASS |
| `observability/20261211T112033Z` | git-8d7fec7e0113 | `validate-observability-netpol.ps1` | 0 | PASS |
| `live/20261211T133804Z` | git-c689c0f26b46 | `validate-live-e2e.ps1 -Image …` | 0 | PASS |
| `observability/20261211T133930Z` | git-c689c0f26b46 | `validate-observability-netpol.ps1` | 0 | PASS |

The final E2E run covered:

- 5/5 three-hop requests returned HTTP 200.
- Three denial probes (`169.254.169.254`, `127.0.0.1:9091`, unlisted port 9001) all ended in Job
  `Failed` with no HTTP 200 leaked.
- Exact deltas: requests 8, success 5, failed 3, latency count 8, circuits 8 on each hop,
  `ssrf_denials` 3, `destination_denials{not_allowlisted}` 3, `address_range` 0, `malformed` 0.
- Circuits destroyed: 8 per hop, with 0 still active afterwards.
- All four relay containers reported the same image ID.

Observability: 3/3 scrape targets up, 10 panels with 17 queries returning data, Grafana
datasource present, and 17/17 NetworkPolicy allow/deny probes as expected.

Fail-closed on `git-c689c0f26b46`: with the middle relay at 0 replicas the client Job failed
after 12 s (timeout); restore to Ready took 5.2 s and the next request completed. With the exit
relay at 0 replicas the Job failed after 11 s; restore took 4.5 s and the next request completed.
Replicas were returned to 1. Link rekeys were 0 because the 3600 s interval had not elapsed.

Compose (`docker compose -p pr-compose-verify`, `PRIVATE_RELAY_IMAGE=private-relay:git-c689c0f26b46`):

- `up --wait`: exit 0 after 28 s; 4 services healthy.
- Allowed client request: HTTP 200 (exit 0).
- Metadata URL request: exit 1. The exit relay intentionally does not log destinations.
- Direct egress from entry to `1.1.1.1:443`: exit 1 (the network is `internal: true`).
- `down -v --timeout 15`: exit 0 after 3 s, leaving 0 containers.

## 6. Test results

| Suite | Baseline (8d7fec7, previous report) | Now (`246aa9e`) |
|-------|-------------------------------------|-----------------|
| Python `pytest -q` | 179 passed, 2 skipped | **217 passed, 3 skipped**, exit 0 (skips: Trivy binary absent; two symlink tests lack privilege) |
| Rust `cargo test --workspace --locked` | 89/0/0 | **89 passed, 0 failed, 0 ignored**, exit 0 |
| Rust fmt / clippy `-D warnings` / release build | 0 / 0 / 0 | 0 / 0 / 0 |
| `cargo audit` / `cargo deny check` | 0 / ok | 0 / ok (an earlier attempt failed only on a GitHub TLS timeout) |
| Go `go test ./...` (worker, operator) on go1.27.5 | ok | ok, ok |

New tests:

- 31 evidence tests: 30 pass, and 1 symlink test is skipped (no privilege).
- 8 runtime/policy cases (4 test functions) in `test_openvex_policy_and_validator.py`.

A Rust resilience test failed once under host load (`left: 1, right: 0` at
`resilience_tests.rs:582`, a fixed 100 ms sleep). It was rerun 5/5 in isolation, then fixed with
a bounded poll that keeps the assertion. After the fix, the full file passed in 32 of 33 runs.
The one remaining failure, which came right after the change, was not captured, so its cause is
unknown.

## 7. Supply-chain findings

| Scan | Before | After |
|------|--------|-------|
| Trivy image (`aquasec/trivy:0.58.1`) | C1 H24 M115 L99 U17; 51 fixable | C1 H8 M90 L89 U17; **0 fixable** |
| govulncheck v1.1.4 | GO-2026-7038 reachable in both modules (go1.27.4) | No vulnerabilities (go1.27.5) |
| pip-audit 2.9.0, VEXReach dependency closure (34 packages) | anyio, certifi, pydantic-settings, starlette | floors added in `pyproject.toml`; installed versions upgraded |
| npm audit (`relay-site`, tracked) | 0 | 0 |
| gitleaks v8.21.2 (31 commits) | 4 findings | all 4 verified false positives, listed in `.gitleaksignore` |
| Trivy fs | 7 HIGH, all `urllib3` in `tests/fixtures/discovery/sample_app` (intentional fixture) | unchanged by design |
| `cargo audit` | 0 (1 documented exemption) | 0 |

CycloneDX SBOMs were generated for the image and the repository (`sbom-*.cdx.json` in evidence).

The pip-audit of the whole shared `.venv` reported 370 advisories in 42 packages. Almost all are
in packages VEXReach does not use (torch, jupyter, langchain and others), so that run is not a
VEXReach result.

The 9 HIGH/CRITICAL image findings that remain have no Debian fix available. They are
`zlib1g` CVE-2023-45853 (minizip, which the relay does not use), gzip, libacl1, systemd libs,
ncurses and perl-base. Remediation options: a distroless or static runtime base (requires
reworking the validation scripts that `exec` into pods), or waiting for Debian fixes.

The RUSTSEC-2026-0620 exemption was checked against source. In curve25519-dalek 4.1.3,
`build.rs` emits `cfg(nightly)` only when the compiler is nightly, and every AVX-512 path is
gated by `cfg(all(curve25519_dalek_backend = "simd", nightly))`. The toolchain is pinned to
stable 1.93.1 (local and in the Docker builder), and no `RUSTFLAGS` or `target-cpu` is set, so
the affected code is not compiled. The advisory also states that x-only X25519 (used via snow)
is unaffected. Caveat: a future nightly fuzzing build would compile the AVX-512 backend into fuzz
binaries only.

## 8. Lint classification (ruff, `packages apps tests`, 508 findings)

| Class | Count | Disposition |
|-------|-------|-------------|
| E501 line length | 322 | Style; fix opportunistically when touching lines |
| UP017/UP042/UP037/I001 modernisation | 93 | Auto-fixable style; one dedicated commit later |
| B008 call in default (FastAPI/Typer `Depends`/`Option`) | 42 | Idiomatic for these frameworks; not defects |
| F401/F841/B007 unused names | 28 | Low-risk cleanup batch |
| S506/S314 unsafe YAML/XML | 10 | **All in `tests/fixtures/`** (intentionally vulnerable analysis targets, never executed); no production occurrence |
| S108/S105/S106 test literals | 7 | Test data only |
| S603 subprocess (Go worker), S110/S112 | 4 | Reviewed: fixed argv, no shell; except-pass sites should log (follow-up) |

## 9. Evidence signing (Phase B)

See ADR-007. CLI: `vexreach evidence keygen --out-dir <outside repo>`,
`vexreach evidence sign <dir> --key <pem> --source <tree>`, and
`vexreach evidence verify <dir> --trust-store <json> [--expected-assessment-id] [--expected-commit] [--require-clean-source]`.
Regression tests cover:

- modified, missing and unlisted artifacts
- an invalid or forged signature
- the wrong key
- a revoked key, and a retired key that still verifies
- a payload-type swap
- an unsupported manifest version
- a non-canonical payload
- replay against another assessment or commit
- dirty or unknown source state
- a symlinked artifact
- keygen refusing to write inside a Git work tree or overwrite a key
- an encrypted key round trip
- a trust-store key-id mismatch
- a malicious repository `filter.*.clean` and `core.fsmonitor`. Without the hardening they
  execute, which the test's control run shows on this host; through the probe they do not.

## 10. Remaining risks and limitations

- Signed evidence does not make storage immutable and provides no trusted timestamp. It is only
  as strong as key custody and the trust store.
- The cluster now runs `private-relay:git-c689c0f26b46` while the tracked manifests still say
  `private-relay:v0.1`. This is intentional for validation; promote by tag in a later change.
- Docker Desktop's proxy instability can recur; CI builds are the reproducible path.
- No benchmarks were re-measured, no fuzzing was run, no multi-replica test was done, and no
  frontend was integrated in this session.

## 11. Deployment and rollback

Deploy:

```powershell
docker build -t private-relay:git-<sha12> private-relay
kind load docker-image private-relay:git-<sha12> --name private-relay
kubectl --context kind-private-relay -n private-relay set image deployment/private-relay-entry relay-entry=private-relay:git-<sha12>
# likewise: middle (relay-middle), exit (relay-exit), destination (demo-dest)
powershell -File private-relay/scripts/validate-live-e2e.ps1 -Image private-relay:git-<sha12>
powershell -File private-relay/scripts/validate-observability-netpol.ps1
```

Rollback: run the same `set image` commands with `private-relay:v0.1` (still loaded on the node),
or use `kubectl rollout undo deployment/<name>`. For code, revert the merge commit. No cluster
recreation is needed.

## 12. GitHub

The branch is pushed to `origin` (`https://github.com/adityasystems99/VEXREACH`). The GitHub CLI
is not installed, so no PR was created or checked from this host. Open one at
`https://github.com/adityasystems99/VEXREACH/pull/new/feat/vexreach-integrated-hardening`.
