# Integrated Hardening & Verification Report — 2026-12-11

Branch `feat/vexreach-integrated-hardening`, based on `master@181ad0e`.
Environment: Windows 11, Python 3.14.0 (.venv), Rust 1.93.1 (pinned), Go 1.27.4, Node 24.12.0,
Docker 29.5.3, kind v0.27.0 (node v1.32.2, Calico), Prometheus v2.53.0, Grafana 11.1.0.

All numbers below were produced in this session. Historical reports are unchanged.

## 1. Baseline (before changes)

| Check | Result |
|---|---|
| `git status` | Only `private-relay/Dockerfile` modified (intelligence crate missing from cache stage); untracked `relay-launch/`, `relay-site/{public,src/assets,src/counter.js,src/style.css}`, `relay-web/`, `vexreach-web/` — **left untouched** |
| Python `pytest` | 164 passed, 2 skipped |
| Rust `cargo test --workspace --locked` | 84 passed, 0 failed, 0 ignored (7 crates) |
| `cargo audit` | **exit 1: 2 vulnerabilities** (snow 0.9.6 RUSTSEC-2026-0626; curve25519-dalek 4.1.3 RUSTSEC-2026-0620) + 4 yanked crates |
| `cargo deny check` | advisories FAILED |
| Docker daemon / kind API | both down at session start |

## 2. Defects found and fixed

| # | Area | Defect | Fix | Regression tests |
|---|---|---|---|---|
| 1 | Reachability | `nx.all_simple_paths` enumerated directly; `max_paths` only capped *collected* paths, so an unreachable target in a dense graph caused exhaustive DFS (reproduced: still running when killed at 20 s on a 12×6 layered graph) | Ancestor-pruned search, guaranteed BFS shortest path, DFS bounded by `max_paths`, `max_path_search_steps`, `path_search_timeout_seconds`; budget exhaustion ⇒ `analysis_incomplete` | 2 (dense unreachable < 2 s with 0 DFS steps; budget exhaustion keeps shortest path + flags truncation) |
| 2 | OpenVEX policy | `not_affected` only required candidates to *exist* in dependency source; an incomplete or AI-proposed candidate list could establish safety; missing per-finding intelligence was not a blocker | Manifest `coverage` (`complete`/`partial`/`unknown`, default `unknown`) + declared count propagated to results; new RULE_05 blockers: non-complete coverage, count mismatch, AI/low-confidence provenance, no intelligence report, no correlated advisory record | 10 (parametrized gates, truncation/parse failure, incomplete scan, runtime observation, AI manifest default) |
| 3 | AI patch retrieval | After one validated redirect, any status < 400 (incl. a second 3xx) was stored as a RETRIEVED patch with SHA-256; no total deadline (slow-drip); `patch-diff.githubusercontent.com` not allowlisted so real GitHub `.diff` fetches always failed | One redirect max, HTTP 200 only, declared Content-Length check, total deadline, allowlist GitHub patch host | 1 (chain, one-hop OK, 204/404, declared size, slow drip < 2 s) |
| 4 | Relay supply chain | snow 0.9.6 handshake rollback bug (RUSTSEC-2026-0626); yanked serde/pin-project-lite | snow 0.9.7; serde 1.0.230; pin-project-lite 0.2.19; `.cargo/audit.toml` mirrors the existing justified RUSTSEC-2026-0620 exemption; `rust-toolchain.toml` pins stable so the exemption's precondition is enforced | `cargo audit` exit 0; `cargo deny` all ok |
| 5 | Exit SSRF policy | `allow_loopback_for_test` worked with an empty allowlist (exit could reach any local service, e.g. its own metrics port); `fd00:ec2::254` (AWS IPv6 IMDS, ULA) reachable under the private-test exception; allowlist and IP-range denials indistinguishable | Loopback exception requires explicit allowlist; IMDSv6 always denied; typed `DestinationDenialReason`; new `private_relay_destination_denials_total{reason}` (bounded labels; `ssrf_denials_total` semantics unchanged) | 5 Rust tests + integration harness now scopes every test exit to its destinations |
| 6 | Kubernetes | Grafana admin password hardcoded in tracked manifest; panel "Relay Restarts & Uptime" had no restart data; Grafana port documented as 3000, 13000 and 3001 | Secret-sourced credentials + generator script (context-guarded, CSPRNG, never written to disk); panel renamed with honest description; single default `13000:3000` | kustomize render check in CI; live rollout verified |
| 7 | Container build | Intelligence crate absent from Dockerfile cache stage | Pre-existing user change preserved and committed | CI container job (live build BLOCKED, §5) |
| 8 | CI | `aquasecurity/trivy-action@0.28.0` tag does not exist; no Rust/container/manifest/frontend CI; actions unpinned; no secret scan | New `private-relay.yml`; SHA-pinned actions; `permissions: contents: read`; gitleaks | — (CI not yet executed: PR not created, §6) |
| 9 | Test flake | `mid_frame_cancellation_poisons_link_session` failed once when the host was starved (inner 2 s timer beat the 40 ms outer one) | Inner timeouts 30 s; assertion unchanged | 3 consecutive passes + full suites |

## 3. Final automated results

| Command | Result | Exit |
|---|---|---|
| `pytest -q` | **179 passed, 2 skipped** (Trivy binary absent; Windows symlink privilege) | 0 |
| `ruff check .` | 526 violations (baseline 529; none on changed lines) | 1 (pre-existing) |
| `cargo fmt --all -- --check` | clean | 0 |
| `cargo check --workspace --locked` | ok | 0 |
| `cargo test --workspace --locked` | **89 passed, 0 failed, 0 ignored** | 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 warnings | 0 |
| `cargo build --workspace --release --locked` | ok | 0 |
| `cargo audit` | 0 vulnerabilities (82 crates; 0620 exempted with justification) | 0 |
| `cargo deny check` | advisories, bans, licenses, sources ok | 0 |
| `go vet ./... && go test ./...` (worker, operator) | ok | 0 |
| `kubectl kustomize private-relay/k8s/` | 49 objects; dashboard JSON 10 panels | 0 |
| `relay-site` `npm ci && vite build` (tracked files only) | ok | 0 |

## 4. Live cluster verification (`kind-private-relay`)

Deployed relay image: **pre-change `private-relay:v0.1`** (the new relay code could not be built into an image, §5). Grafana manifest change **was** rolled out.

Environment recovery: after each Docker Desktop restart the node reported `container runtime is down` (containerd CRI status RPC hung on a looping sandbox). Restarting containerd inside the node container restored it without recreating the cluster.

| Validation | Evidence (gitignored) | Result |
|---|---|---|
| 5 sequential three-hop requests (`validate-live-e2e.ps1`) | `evidence/live/20261211T091742Z` | **PASS**: 5/5 Jobs Complete, HTTP/1.1 200 OK, 0 pod restarts; exact deltas: exit requests +5, success +5, failed +0, latency count +5, circuits created +5 on each hop, SSRF +0; destroyed +5/hop, active 0 |
| Earlier runs | `…/20261211T062002Z`, `…/20261211T063157Z` | Relay behaviour correct; verdicts FAIL due to (a) a script status-regex bug, (b) host suspend during request 5 (7,555 s wall gap). Both script issues fixed |
| Scrape targets | `evidence/observability/20261211T091901Z` | entry/middle/exit `up=1` |
| 10 dashboard panels (17 queries, read from the live ConfigMap) | same | 0 NO_DATA; 8 VALUE incl. p50 3.75 ms / p95 92.5 ms latency; 9 real ZERO (idle error/timeout/SSRF counters) |
| Grafana | same | health `database: ok`, v11.1.0; datasource `Prometheus` (uid `prometheus`, default) using Secret-sourced credentials |
| Calico enforcement (17 TCP probes) | same | **17/17 as expected**: allowed entry→middle, middle→exit, exit→destination, prometheus→3 metrics, grafana→prometheus; denied hop-skip, bypass to destination, reverse, lateral metrics, destination egress, grafana→metrics, prometheus→destination, exit→kube-apiserver, entry→169.254.169.254 |
| Relay held at 0 replicas, request sent | session log | **Fail closed**: middle down → `connection: FAILED (HandshakeTimeout)`; exit down → `operation timed out: waiting for link frame`; restore to Ready 4.4 s / 4.8 s |
| Pod deletion (middle, exit, entry) | session log | Replacement Ready in 10.2 / 10.3 / 9.3 s; request through replacement (same pinned identity) OK — outage window shorter than client start-up, so this measures recovery only |
| Post-recovery | `evidence/live/20261211T092125Z` | 3/3 OK, all targets up, PASS |

## 5. Blocked

| Item | Blocker | Remediation |
|---|---|---|
| Docker image rebuild, Compose suite, Trivy image scan, live test of new relay code | `registry-1.docker.io` / `auth.docker.io` TLS handshake time out from this host (crates.io and GitHub work); `rust:1.93.1-slim-bookworm` and `debian:bookworm-slim` not cached; WSL Ubuntu 24.04 has no Rust and glibc 2.39 > bookworm 2.36 | On a network that reaches Docker Hub: `cd private-relay; docker build -t private-relay:v0.1 .; kind load docker-image private-relay:v0.1 --name private-relay; kubectl -n private-relay rollout restart deploy; powershell -File scripts/validate-live-e2e.ps1` |
| `cargo fuzz` / ASan | nightly toolchain not installed (and would conflict with the pinned-stable exemption rationale) | Run in an isolated nightly environment |
| gitleaks / Trivy locally | not installed | Covered in CI (`security.yml`) |
| PR creation | `gh` CLI not installed | See PR text in the delivery summary |

## 6. Measured performance (new code, in-process loopback, Windows host)

`cargo run --release --locked -p private-relay-cli --example v02_benchmark` (exit 0, 0 errors in every phase, post-run active circuits 0/0/0):

| Scenario | rps | p50 | p95 | p99 |
|---|---|---|---|---|
| 3-hop cold, 1 KiB (10×) | 145 | 6.94 ms | 8.44 ms | 8.44 ms |
| 3-hop reused circuit, 1 KiB (100×) | 696 | 1.37 ms | 1.86 ms | 2.37 ms |
| 3-hop reused circuit, 64 KiB (40×) | 71.6 | 13.2 ms | 14.9 ms | 35.3 ms |
| 3-hop 8 concurrent, 1 KiB (120) | 3,032 | 2.55 ms | 3.29 ms | 3.45 ms |
| 3-hop sustained 5 s, 4 circuits, 12 KiB | 780 (3,883 ok) | 4.94 ms | 6.41 ms | 7.79 ms |

Not run this session: extended soak, CPU/memory sampling, rekey-rate under load in the cluster. Historical figures in `private-relay/docs/V02_PERFORMANCE_REPORT.md` / `V03_EXTENDED_RELIABILITY_REPORT.md` are from earlier runs and are not comparable one-to-one.

## 7. Not done in this session (honest scope)

Part A items reviewed but not changed: CycloneDX/Trivy parsing, OSV caching, attack-path/taint, risk engine, evidence signing/verification command, hybrid runtime, What-If simulator, Go reachability depth, REST/front-end integration. Part B: multi-replica remains a prototype. The untracked frontends (`relay-web`, `relay-launch`, `vexreach-web`, untracked `relay-site` files) were not inspected for integration and were not committed.

## 8. Security guarantees and non-guarantees

- Guarantees (tested): fail-closed VEX gates above; AI cannot set verdicts or unlock `not_affected`; bounded graph search; SSRF policy as described; CNI hop isolation on this cluster.
- Non-guarantees: no external security audit; no resistance to global traffic correlation or relay collusion; SHA-256 evidence hashing is integrity checking, not authenticity or immutability; static reachability does not prove exploitability; not production-ready.
