# Private Relay v1.0 — Release Checklist

**Branch:** `master`  
**v0.3 Milestone Commit (full SHA):** `002193164feba86000d0673d954b2edbb55c9330`  
**v1.0 RC Documentation Commit (full SHA):** `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`  
**Clean-Room Validation Date:** 2026-11-30  

> [!NOTE]
> **Evidence classification key:**
> - **VERIFIED** — freshly executed and passed in the current environment.
> - **VERIFIED OFFLINE** — freshly executed successfully without external network or live infrastructure.
> - **HISTORICAL EVIDENCE** — result from a prior sprint run; not independently re-executed in clean-room validation.
> - **NOT VERIFIED** — no sufficient current evidence exists.
> - **BLOCKED** — attempted or required but prevented by an identified environmental or dependency limitation.

---

## Track A — Technical Verification

| # | Item | Command / Evidence | Status |
|---|------|--------------------|--------|
| A-01 | `cargo fmt --all -- --check` | Passed — exit 0 (clean-room: 2026-11-30) | ✅ VERIFIED |
| A-02 | `cargo clippy --offline --workspace --all-targets -- -D warnings` | Passed — 0 errors (clean-room: 2026-11-30) | ✅ VERIFIED |
| A-03 | `cargo test --offline --workspace` | 72 tests, 0 failures — see test count table (clean-room: 2026-11-30) | ✅ VERIFIED |
| A-04 | `cargo check --offline --locked --bins` | Passed — exit 0 (clean-room: 2026-11-30) | ✅ VERIFIED |
| A-05 | Release binaries build (`cargo build --release --locked`) | Built at commit `cba2a2f`; re-run in clean-room (see build report) | ✅ VERIFIED |
| A-06 | Docker image build (`docker build -t private-relay:v0.1 .`) | v0.3 sprint — Docker engine not available in clean-room | HISTORICAL EVIDENCE |
| A-07 | Docker Compose configuration valid | `docker compose config` validated in v0.3 sprint; Compose file inspected offline | VERIFIED OFFLINE |
| A-08 | Docker Compose integration tests | `demo/run-docker-demo.ps1` — 10/10 scenarios in v0.3 sprint | HISTORICAL EVIDENCE |
| A-09 | Kubernetes Kustomize validation | `kubectl kustomize k8s/` — manifests rendered offline (clean-room: 2026-11-30) | ✅ VERIFIED OFFLINE |
| A-10 | Kubernetes live deployment (kind cluster) | v0.3 sprint — K8s unavailable in clean-room | HISTORICAL EVIDENCE |
| A-11 | Calico NetworkPolicy enforcement | 15/15 live probes in v0.3 sprint | HISTORICAL EVIDENCE |
| A-12 | Prometheus metrics health | All scrape targets green in v0.3 sprint | HISTORICAL EVIDENCE |
| A-13 | Grafana dashboard | 10 panels verified in v0.3 sprint | HISTORICAL EVIDENCE |
| A-14 | Graceful shutdown (SIGTERM handling) | Verified by `resilience_entry_sigterm_mid_request_drains_cleanly` test (clean-room: 2026-11-30) | ✅ VERIFIED |

### Test Suite Breakdown (A-03) — Clean-Room Evidence

**Total: 72 individual test cases, 0 failures, 0 ignored.**

> [!NOTE]
> A prior checklist version listed ~42 tests in its suite breakdown — that was an incomplete enumeration, not the actual total. The definitive count comes from fresh `cargo test --offline --workspace` output (2026-11-30).

| Test suite | Individual tests | Result |
|-----------|-----------------|--------|
| `cli` integration (inc. `multi_process_os_three_hop_demo_and_failure_scenarios`) | 5 | ✅ |
| `fuzz_http_response_parser_and_url_invariants` | 1 | ✅ |
| `e2e_relay` integration (11 cases) | 11 | ✅ |
| `multireplica_prototype` | 1 | ✅ |
| `resilience` integration | 6 | ✅ |
| `crypto_tests` | 6 | ✅ |
| `crypto_invariant_fuzz` | 2 | ✅ |
| `key_lifecycle_tests` | 3 | ✅ |
| `rekey_stress_all_ten_protocol_and_nonce_scenarios` | 1 | ✅ |
| `fuzz_config_tests` | 2 | ✅ |
| `network_tests` | 7 | ✅ |
| `tcp_rekey_tests` | 2 | ✅ |
| `protocol_adversarial` | 5 | ✅ |
| `protocol_tests` integration | 10 | ✅ |
| `engine::tests` | 1 | ✅ |
| `metrics_endpoint` | 1 | ✅ |
| `relay_integration` | 8 | ✅ |
| **Total** | **72** | **0 failures** |

---

## Track B — Reliability & Soak Testing

> [!IMPORTANT]
> **Soak evidence reconciliation:** The soak run in `docs/V03_EXTENDED_RELIABILITY_REPORT.md` ran for **5,477 seconds** (not 1,800 s) due to concurrent failure-injection tests. It recorded **4 unexpected errors and 4 connection drops** at the final tick. The historical report attributes these to external K8s pod-kill events; this attribution is plausible but not conclusive. A clean, isolated 1,800-second soak with no concurrent activity is **NOT VERIFIED**.

| # | Item | Evidence | Status |
|---|------|---------|--------|
| B-01 | Soak test run (nominal 1,800 s target) | `V03_EXTENDED_RELIABILITY_REPORT.md` — actual elapsed 5,477 s, concurrent failure injection, 4 unexpected errors | HISTORICAL EVIDENCE (qualified — see note) |
| B-02 | Rekey continuity during soak | 128,109 rekeys over 5,477 s — 0 rekey failures | HISTORICAL EVIDENCE |
| B-03 | Memory bounded during soak | ~23.5 MiB peak, 11 periodic samples, bounded growth | HISTORICAL EVIDENCE |
| B-04 | Latency within bounds during soak | p50=7.47 ms at tick 600 s | HISTORICAL EVIDENCE |
| B-05 | 0 auth failures during soak | `total_auth_fail == 0` asserted | HISTORICAL EVIDENCE |
| B-06 | 4 unexpected errors (soak + K8s pod kills) | Attributed to K8s pod-kill events; not conclusively proven non-protocol | HISTORICAL EVIDENCE |
| B-07 | Clean isolated 1,800-second soak | Not performed — no fresh evidence | ❌ NOT VERIFIED |

---

## Track C — Fuzzing & Adversarial Testing

| # | Item | Evidence | Status |
|---|------|---------|--------|
| C-01 | Offline mutation fuzz (config) | 2,000,048 total exec, 0 failures — `V03_ADVANCED_FUZZING_REPORT.md` | HISTORICAL EVIDENCE |
| C-02 | HTTP request fuzz seeds | Covered — oversized, malformed, adversarial | HISTORICAL EVIDENCE |
| C-03 | Protocol handshake adversarial seeds | Wrong key, truncated, replay, nonce-exhaustion | HISTORICAL EVIDENCE |
| C-04 | SSRF denial (Rust unit test) | `e2e_ssrf_and_destination_connect_errors_propagate_without_crashing_circuit` | ✅ VERIFIED |
| C-05 | Oversized payload rejection (Rust unit test) | `e2e_oversized_request_and_oversized_response_are_enforced` | ✅ VERIFIED |
| C-06 | Timeout rejection (Rust unit test) | `e2e_slow_destination_triggers_exit_timeout_code` | ✅ VERIFIED |
| C-07 | libFuzzer / cargo-fuzz continuous fuzzing | Not configured | NOT APPLICABLE (v1.0 scope) |

---

## Track D — Supply Chain & Container Security

| # | Item | Evidence | Status |
|---|------|---------|--------|
| D-01 | Cargo.lock present and pinned (81 packages) | Inspected offline (clean-room: 2026-11-30) | ✅ VERIFIED OFFLINE |
| D-02 | 100% permissive SPDX licenses | `V03_SUPPLY_CHAIN_SECURITY_REPORT.md` | HISTORICAL EVIDENCE |
| D-03 | Zero embedded secrets in codebase | `git grep` scan — 0 hits (clean-room: 2026-11-30) | ✅ VERIFIED |
| D-04 | Two-stage Docker build | `Dockerfile` inspected offline | ✅ VERIFIED OFFLINE |
| D-05 | `cargo audit` (online CVE advisory scan) | BLOCKED — offline sandbox; no network access | ❌ BLOCKED |
| D-06 | `cargo deny check advisories licenses bans sources` | BLOCKED — offline sandbox | ❌ BLOCKED |
| D-07 | Debian runtime package inventory | 88 packages in v0.3 sprint | HISTORICAL EVIDENCE |
| D-08 | No Docker socket in application containers | Confirmed in all Compose + K8s manifests (offline) | ✅ VERIFIED OFFLINE |

---

## Track E — Documentation

| # | Item | Path | Status |
|---|------|------|--------|
| E-01 | System Architecture document | `docs/architecture/SYSTEM_ARCHITECTURE.md` | ✅ CREATED (v1.0 RC sprint) |
| E-02 | Protocol Specification document | `docs/architecture/PROTOCOL_SPECIFICATION.md` | ✅ CREATED (v1.0 RC sprint) |
| E-03 | Threat Model document | `docs/architecture/THREAT_MODEL.md` | ✅ CREATED (v1.0 RC sprint) |
| E-04 | Security Assumptions document | `docs/architecture/SECURITY_ASSUMPTIONS.md` | ✅ CREATED (v1.0 RC sprint) |
| E-05 | Main README expanded (v1.0 RC) | `README.md` — 13 sections | ✅ UPDATED (v1.0 RC sprint) |
| E-06 | Demo script | `scripts/demo_v1.ps1` — 3 scenarios (A, B, C) + optional tests | ✅ CREATED (v1.0 RC sprint) |
| E-07 | Release checklist | `docs/V1_RELEASE_CHECKLIST.md` (this file) | ✅ CORRECTED (clean-room validation) |
| E-08 | RC report | `docs/V1_RELEASE_CANDIDATE_REPORT.md` | ✅ CORRECTED (clean-room validation) |
| E-09 | Clean-room validation report | `docs/V1_CLEAN_ROOM_VALIDATION_REPORT.md` | ✅ CREATED (clean-room validation) |
| E-10 | KNOWN_ISSUES.md up to date | Existing file covers all known limitations | ✅ VERIFIED |

---

## Track F — External Reviews (Gates for Production)

| # | Item | Status | Note |
|---|------|--------|------|
| F-01 | External cryptographic audit | ❌ NOT VERIFIED | Required before production deployment |
| F-02 | Independent penetration test | ❌ NOT VERIFIED | Required before production deployment |
| F-03 | Formal verification of Noise handshake | ❌ NOT VERIFIED | Out of scope for v1.0 RC |
| F-04 | Online `cargo audit` with current advisory DB | ❌ BLOCKED | Run in an online environment |
| F-05 | Key rotation runbook drafted and tested | ❌ NOT VERIFIED | `relay-keygen` exists; operational runbook not created |

---

## Demo Script — Reconciled Scenarios

**Script:** `scripts/demo_v1.ps1`  
The script implements 3 scenarios (A, B, C) plus an optional Rust test step. SSRF, timeout, and oversized-payload are **NOT** script scenarios — they are covered by Rust unit tests.

| Scenario | In `demo_v1.ps1` | In Rust unit tests |
|----------|-----------------|-------------------|
| Successful 3-hop request | ✅ Scenario A | ✅ `e2e_three_hop_empty_small_and_exact_64kib_requests_succeed` |
| Log PII verification | ✅ (within Scenario A) | ✅ `tracing_logs_never_contain_ips_destinations_keys_or_payloads` |
| Prometheus metrics | ✅ Scenario B (graceful skip if unreachable) | ✅ `e2e_three_hop_prometheus_metrics_and_privacy_bounds` |
| Graceful SIGTERM shutdown | ✅ Scenario C | ✅ `resilience_entry_sigterm_mid_request_drains_cleanly` |
| Optional Rust tests | ✅ Step 7 (optional) | — |
| Timeout rejection | ❌ Not in script | ✅ `e2e_slow_destination_triggers_exit_timeout_code` |
| SSRF rejection | ❌ Not in script | ✅ `e2e_ssrf_and_destination_connect_errors_propagate_without_crashing_circuit` |
| Oversized payload rejection | ❌ Not in script | ✅ `e2e_oversized_request_and_oversized_response_are_enforced` |

---

## Release Gate Summary

| Gate | Status |
|------|--------|
| All Rust checks pass (fmt, clippy, 72 tests, check) | ✅ VERIFIED (clean-room 2026-11-30) |
| `cargo build --release --locked` | ✅ VERIFIED (clean-room 2026-11-30) |
| Kubernetes manifests render offline | ✅ VERIFIED OFFLINE |
| Docker Compose + K8s live integration tests | HISTORICAL EVIDENCE (v0.3 sprint) |
| 30-min soak: 0 auth failures, memory bounded | HISTORICAL EVIDENCE (qualified — concurrent failure injection, 4 unexpected errors) |
| Clean isolated 1,800 s soak | ❌ NOT VERIFIED |
| 2 M+ fuzz executions: 0 failures | HISTORICAL EVIDENCE (v0.3 sprint) |
| Supply chain: pinned Cargo.lock, 0 embedded secrets | ✅ VERIFIED |
| `cargo audit` online scan | ❌ BLOCKED |
| External cryptographic audit | ❌ NOT VERIFIED |
| Key rotation runbook | ❌ NOT VERIFIED |

---

## Release Classification

> **RELEASE CANDIDATE WITH LIMITATIONS**
>
> All Rust engineering gates are VERIFIED in a fresh clean-room build. Docker and Kubernetes live integration tests are HISTORICAL EVIDENCE (v0.3 sprint) — not re-verified due to environment blockers. Two production-readiness gates (online CVE scan, external audit) remain open. Soak evidence contains concurrent failure-injection activity; a clean isolated soak is NOT VERIFIED.
>
> This build is suitable for: code review, demonstration, independent reproducibility testing.  
> This build is **NOT suitable for**: production deployment, real privacy-sensitive use, public network exposure.
