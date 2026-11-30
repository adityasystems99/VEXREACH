# VEXREACH Private Relay v1.0 — Release Candidate Report

**Project:** VEXREACH Private Relay  
**Version:** v1.0 Release Candidate  
**Branch:** `master`  
**v0.3 Milestone Commit (full SHA):** `002193164feba86000d0673d954b2edbb55c9330`  
**v1.0 RC Documentation Commit (full SHA):** `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`  
**Date:** 2026-11-29 (clean-room validation: 2026-11-30)  
**Rustc:** `1.93.1 (01f6ddf75 2026-02-11)` | **Cargo:** `1.93.1`

> [!WARNING]
> This project is an **unaudited research prototype**. It has not been externally audited, does not defeat global traffic correlation, and must not be deployed for production privacy guarantees. All claims below are strictly `VERIFIED`, `VERIFIED OFFLINE`, `HISTORICAL EVIDENCE`, `NOT VERIFIED`, or `BLOCKED`.

> [!NOTE]
> **Evidence classification key:**
> - **VERIFIED** — freshly executed and passed in the current environment (2026-11-30 clean-room validation).
> - **VERIFIED OFFLINE** — freshly executed successfully without external network or live infrastructure.
> - **HISTORICAL EVIDENCE** — result from a prior sprint run; not independently re-executed in the clean-room validation.
> - **NOT VERIFIED** — no sufficient current evidence exists.
> - **BLOCKED** — attempted or required but prevented by an identified environmental or dependency limitation.

---

## 1. Project Overview

VEXREACH Private Relay is an engineering research prototype implementing a fixed 3-hop privacy-preserving relay in Rust. It demonstrates:

- **Protocol:** Telescopic `Noise_NK` onion circuits + `Noise_IK` link sessions
- **Cryptography:** X25519 DH, ChaCha20-Poly1305 AEAD, HKDF-SHA256 key derivation
- **Memory safety:** `ZeroizingCryptoResolver` — all session keys wiped on `Drop`
- **Deployment:** Docker Compose (5-container) + Kubernetes (Kustomize + Calico)
- **Observability:** Zero-PII Prometheus metrics + 10-panel Grafana dashboard

This RC consolidates v0.1 through v0.3 engineering sprints (Days 1–10 + v0.2 + v0.3) into a single reproducible, well-documented deliverable.

---

## 2. Architecture Summary

```
Client → Entry (Noise_NK) → Middle (Noise_IK) → Exit (Noise_IK) → Destination
```

Each relay peels exactly one layer of AEAD encryption:
- **Entry** sees client TCP source; does NOT see destination
- **Middle** sees neither client nor destination
- **Exit** sees destination; does NOT see client source; enforces SSRF

Full architecture: [`docs/architecture/SYSTEM_ARCHITECTURE.md`](./architecture/SYSTEM_ARCHITECTURE.md)

**Binary inventory:**

| Binary | Role | Port |
|--------|------|------|
| `relay-entry` | First-hop circuit manager | 9101 |
| `relay-middle` | Mid-hop forwarder | 9102 |
| `relay-exit` | Final-hop + SSRF guard + HTTP | 9103 |
| `relay-client` | Onion circuit builder | — |
| `demo-dest` | Test HTTP destination | 9200 |
| `relay-keygen` | X25519 keypair generator | — |

---

## 3. Protocol Implementation

| Parameter | Value | Source |
|-----------|-------|--------|
| Onion circuit handshake | `Noise_NK_25519_ChaChaPoly_BLAKE2s` | `crates/crypto/src/hop.rs` |
| Link-layer handshake | `Noise_IK_25519_ChaChaPoly_BLAKE2s` | `crates/crypto/src/link.rs` |
| AEAD | ChaCha20-Poly1305 | `snow` crate |
| DH | X25519 | `snow` / `x25519-dalek` |
| Key derivation | HKDF-SHA256, directional labels | `crates/crypto/src/keys.rs` |
| Nonce policy | Sequential counter; overflow aborts | `crates/crypto/` |
| Max outer frame | 600 bytes | `crates/network/src/codec.rs` |
| Cell header | 9 bytes (CMD + CIRCUIT_ID + LEN + RSVD) | `crates/protocol/src/cell.rs` |
| TOML config guard | 512 KiB max size | `crates/relay/src/config.rs` |

Full wire format: [`docs/architecture/PROTOCOL_SPECIFICATION.md`](./architecture/PROTOCOL_SPECIFICATION.md)

---

## 4. Security Controls

| Control | Implementation | Status |
|---------|---------------|--------|
| Noise handshake key scrub | `ZeroizingCryptoResolver::drop` — DH key + AEAD key/nonce + hash wiped | ✅ VERIFIED OFFLINE |
| Ephemeral plaintext zeroization | `Zeroizing<Vec<u8>>` wrappers across relay, client, crypto crates | ✅ VERIFIED OFFLINE |
| Deterministic nonces | Sequential counter; no random nonce reuse | ✅ VERIFIED OFFLINE |
| Replay protection | Monotonic nonce enforcement; replayed nonces dropped | ✅ VERIFIED OFFLINE |
| SSRF enforcement | RFC1918 + loopback + link-local + metadata denied post-DNS | ✅ VERIFIED |
| Log redaction | `[REDACTED]` for all IP/URL/key fields | ✅ VERIFIED |
| Container hardening | `readOnlyRootFilesystem`, `drop: ["ALL"]`, UID 10001, `seccompProfile: RuntimeDefault` | ✅ VERIFIED OFFLINE |
| NetworkPolicy | Calico enforces directed hop-chain | HISTORICAL EVIDENCE (v0.3 — 15/15 probes) |
| No Docker socket in containers | Verified in all Compose + K8s manifests | ✅ VERIFIED OFFLINE |
| Config size guard | 512 KiB TOML limit enforced | ✅ VERIFIED OFFLINE |

---

## 5. Test Results

### 5.1 Rust Checks (clean-room validation — 2026-11-30)

| Check | Result | Exit Code |
|-------|--------|-----------|
| `cargo fmt --all -- --check` | ✅ PASS | 0 |
| `cargo clippy --offline --workspace --all-targets -- -D warnings` | ✅ PASS (0 warnings) | 0 |
| `cargo test --offline --workspace` | ✅ PASS — 72 tests, 0 failures | 0 |
| `cargo check --offline --locked --bins` | ✅ PASS | 0 |
| `cargo build --release --locked` | In progress at validation time — see clean-room report | — |

### 5.2 Rust Test Count — Reconciled

**Fresh test count (clean-room, 2026-11-30): 72 individual test cases, 0 failures.**

The historical claim of "72 tests" in KNOWN_ISSUES.md is confirmed accurate. A prior session checklist breakdown listed ~42 tests from an incomplete suite enumeration; that breakdown was incomplete, not the total. The definitive count is obtained from the fresh `cargo test` output.

| Test suite | Individual tests | Result |
|-----------|-----------------|--------|
| `cli` integration (inc. multi-process E2E) | 5 | ✅ |
| `fuzz_http` | 1 | ✅ |
| `e2e_relay` integration | 11 | ✅ |
| `multireplica_prototype` | 1 | ✅ |
| `resilience` integration | 6 | ✅ |
| `crypto_tests` | 6 | ✅ |
| `crypto_invariant_fuzz` | 2 | ✅ |
| `key_lifecycle_tests` | 3 | ✅ |
| `rekey_stress` | 1 | ✅ |
| `fuzz_config_tests` | 2 | ✅ |
| `network_tests` | 7 | ✅ |
| `tcp_rekey_tests` | 2 | ✅ |
| `protocol_adversarial` | 5 | ✅ |
| `protocol_tests` integration | 10 | ✅ |
| `engine::tests` | 1 | ✅ |
| `metrics_endpoint` | 1 | ✅ |
| `relay_integration` | 8 | ✅ |
| **Total** | **72** | **0 failures** |

### 5.3 Integration Tests

| Test | Scenarios | Result |
|------|-----------|--------|
| Docker Compose E2E (`demo/run-docker-demo.ps1`) | 10 scenarios | HISTORICAL EVIDENCE (v0.3) |
| Docker Compose failure injection | 11 scenarios | HISTORICAL EVIDENCE (v0.3) |
| Kubernetes in-cluster traffic | 12 multi-hop traffic tests | HISTORICAL EVIDENCE (v0.3) |
| Calico NetworkPolicy probes | 15 live probe tests | HISTORICAL EVIDENCE (v0.3) |
| Pod-kill recovery | 3 pod-kill events | HISTORICAL EVIDENCE (v0.3) |

> [!NOTE]
> Docker and Kubernetes live integration tests are not re-executed in the clean-room validation environment (Docker engine unavailable; K8s kubeconfig permission error). Historical evidence from v0.3 sprint is preserved as `HISTORICAL EVIDENCE`.

---

## 6. Soak Test Evidence — Reconciled

> [!IMPORTANT]
> **The v0.3 soak run described in `docs/V03_EXTENDED_RELIABILITY_REPORT.md` is NOT an independently isolated, clean 30-minute soak.**
>
> Actual run characteristics:
> - Nominal target duration: **1,800 seconds**
> - Actual elapsed wall-clock time: **5,477 seconds** (extended by concurrent test suite load)
> - Unexpected errors at final tick: **4** (attributed in the historical report to K8s pod-kill events from Track 5's concurrent failure-injection suite)
> - Connection drops at final tick: **4**
> - Concurrent activity: `cli_tests::multi_process_os_three_hop_demo_and_failure_scenarios` (~871 s) and K8s `kubectl delete pod` commands overlapped with the soak binary
>
> The attribution of the 4 unexpected errors to external K8s pod-kill events is the **historical report's interpretation**. It is plausible given the timing (elapsed_s=5476.8, final tick only), but it is not conclusive proof that no protocol defects caused them.
>
> A separate clean, isolated 1,800-second soak with no concurrent failure injection is **NOT VERIFIED** — it was not performed as part of the v1.0 RC sprint or the clean-room validation.

| Metric | Value | Classification |
|--------|-------|----------------|
| Nominal target duration | 1,800 s | HISTORICAL EVIDENCE |
| Actual elapsed time | 5,477 s | HISTORICAL EVIDENCE |
| OK requests (at tick 600 s) | 45,537 | HISTORICAL EVIDENCE |
| OK requests (final) | 50,544 | HISTORICAL EVIDENCE |
| Auth failures | 0 | HISTORICAL EVIDENCE |
| Unexpected errors (final tick) | 4 | HISTORICAL EVIDENCE |
| Connection drops (final tick) | 4 | HISTORICAL EVIDENCE |
| Rekeys (total) | 128,109 | HISTORICAL EVIDENCE |
| Peak memory | ~23.5 MiB | HISTORICAL EVIDENCE |
| Clean isolated 1,800 s soak | — | ❌ NOT VERIFIED |

---

## 7. Docker & Kubernetes Outcomes

| Item | Outcome | Evidence Type |
|------|---------|--------------|
| Docker multi-stage build | Builder separated from runtime | HISTORICAL EVIDENCE |
| Docker binary stripping | Release binaries stripped | HISTORICAL EVIDENCE |
| Docker Compose 5-container topology | entry, middle, exit, demo-dest, relay-client | HISTORICAL EVIDENCE |
| K8s Namespace isolation | `private-relay` namespace enforced | VERIFIED OFFLINE (manifest) |
| K8s Deployments (Recreate, replicas:1) | Single replica per hop | VERIFIED OFFLINE (manifest) |
| K8s Secrets as projected volumes | No env-var secret injection | VERIFIED OFFLINE (manifest) |
| K8s Prometheus scraping | Active scrape targets | HISTORICAL EVIDENCE |
| K8s Grafana dashboards | 10 panels deployed | HISTORICAL EVIDENCE |
| Docker engine available (clean-room) | Engine not running | ❌ BLOCKED |
| K8s cluster available (clean-room) | kubeconfig permission error | ❌ BLOCKED |

---

## 8. Supply Chain Security

| Item | Outcome | Evidence |
|------|---------|---------|
| Cargo.lock packages | 81 total; all pinned | VERIFIED OFFLINE |
| Duplicate crates at runtime | 0 | HISTORICAL EVIDENCE |
| SPDX license compliance | 100% permissive (MIT / Apache-2.0 / ISC) | HISTORICAL EVIDENCE |
| Embedded private keys in repo | 0 found | VERIFIED |
| `cargo audit` (online CVE scan) | ❌ BLOCKED — offline sandbox | BLOCKED |
| `cargo deny` | ❌ BLOCKED — offline sandbox | BLOCKED |
| Debian runtime package inventory | 88 packages documented | HISTORICAL EVIDENCE |
| No Docker socket in application containers | Confirmed in all manifests | VERIFIED OFFLINE |

---

## 9. Documentation Deliverables

| Document | Purpose | Status |
|----------|---------|--------|
| [`docs/architecture/SYSTEM_ARCHITECTURE.md`](./architecture/SYSTEM_ARCHITECTURE.md) | Full architecture + 5 Mermaid diagrams | ✅ CREATED (v1.0 RC sprint) |
| [`docs/architecture/PROTOCOL_SPECIFICATION.md`](./architecture/PROTOCOL_SPECIFICATION.md) | Wire format values from source | ✅ CREATED (v1.0 RC sprint) |
| [`docs/architecture/THREAT_MODEL.md`](./architecture/THREAT_MODEL.md) | 10-threat matrix with status | ✅ CREATED (v1.0 RC sprint) |
| [`docs/architecture/SECURITY_ASSUMPTIONS.md`](./architecture/SECURITY_ASSUMPTIONS.md) | Full assumption inventory | ✅ CREATED (v1.0 RC sprint) |
| [`README.md`](../README.md) | Expanded — 13 sections, architecture diagram | ✅ UPDATED (v1.0 RC sprint) |
| [`scripts/demo_v1.ps1`](../scripts/demo_v1.ps1) | Automated end-to-end demo script | ✅ CREATED (v1.0 RC sprint) |
| [`docs/V1_RELEASE_CHECKLIST.md`](./V1_RELEASE_CHECKLIST.md) | RC verification checklist | ✅ CREATED AND CORRECTED |
| [`docs/V1_RELEASE_CANDIDATE_REPORT.md`](./V1_RELEASE_CANDIDATE_REPORT.md) | Consolidated RC report (this file) | ✅ CORRECTED (clean-room validation) |
| [`docs/V1_CLEAN_ROOM_VALIDATION_REPORT.md`](./V1_CLEAN_ROOM_VALIDATION_REPORT.md) | Independent clean-room validation | ✅ CREATED (clean-room validation) |

---

## 10. Demo Script — Reconciled

**Script:** `scripts/demo_v1.ps1`

The script implements **3 scenarios**, not 4 as the header comment suggests:

| Scenario | Implemented | Notes |
|----------|------------|-------|
| A — Successful 3-hop relay request | ✅ Yes | Via `docker compose run --rm relay-client` |
| Log token verification (no PII) | ✅ Yes | Grep for password/secret/key patterns |
| B — Prometheus metrics endpoint | ✅ Yes | `Invoke-WebRequest http://localhost:9091/metrics` (graceful skip if unreachable) |
| C — Graceful SIGTERM shutdown | ✅ Yes | `docker compose stop relay-entry` + state check |
| Optional Rust unit tests | ✅ Yes | `cargo test --offline --workspace` (optional step 7) |
| Timeout rejection | ❌ Not implemented | No explicit timeout scenario in script |
| SSRF rejection | ❌ Not implemented | No explicit SSRF scenario in script |
| Oversized payload rejection | ❌ Not implemented | No explicit oversized payload scenario in script |
| Cleanup | ✅ Yes | `docker compose down --remove-orphans` on exit |

> [!NOTE]
> SSRF rejection, timeout rejection, and oversized-payload rejection are verified by the Rust unit tests (`e2e_ssrf_and_destination_connect_errors_propagate_without_crashing_circuit`, `e2e_slow_destination_triggers_exit_timeout_code`, `e2e_oversized_request_and_oversized_response_are_enforced`), not by `demo_v1.ps1` itself. The script's header comment claiming "exercises 4 scenarios (success, timeout, SSRF, oversized)" is inaccurate and has been corrected in `V1_RELEASE_CHECKLIST.md`.

The script **requires Docker engine** to be running. It fails gracefully at pre-flight if Docker daemon is unavailable.

**Clean-room demo execution status:** ❌ BLOCKED — Docker engine not running in clean-room environment.

---

## 11. Remaining Limitations

| Limitation | Severity | Plan |
|------------|----------|------|
| No global traffic correlation resistance | CRITICAL | Requires mix network / cover traffic (future research) |
| Colluding relay deanonymization feasible | HIGH | Requires trusted relay selection |
| `cargo audit` / `cargo deny` online scan pending | MEDIUM | Run in online environment |
| External cryptographic audit not performed | HIGH | Required before any real deployment |
| DNS/SSRF TOCTOU: limited to `resolved[0]`, OS resolver integrity | MEDIUM | Documented in KI-05 |
| No IP-based rate limiting | MEDIUM | Deferred to future versions |
| No circuit rotation post-DATA phase | LOW | Deferred to future versions |
| Exit→Destination is plaintext HTTP | MEDIUM | Application-layer TLS is application's responsibility |
| No formal verification of Noise handshake | HIGH | Out of scope for v1.0 |
| Key rotation runbook not drafted or tested | MEDIUM | `relay-keygen` exists; operational runbook not created |
| Multi-replica scaling not implemented | MEDIUM | By design — single-replica per hop in v1.0 |
| Clean isolated 1,800 s soak not performed | MEDIUM | NOT VERIFIED — soak overlapped with failure injection |

---

## 12. Release Classification

> **RELEASE CANDIDATE WITH LIMITATIONS**
>
> **Classification rationale:**
> - All Rust engineering gates (fmt, clippy, 72 tests, check) are VERIFIED in the clean-room environment.
> - Docker and Kubernetes live integration tests are HISTORICAL EVIDENCE (v0.3 sprint); not independently re-verified in clean-room due to environment blockers.
> - Two production-readiness gates remain open: online CVE scan (BLOCKED) and external audit (NOT VERIFIED).
> - Soak evidence is from v0.3 sprint with concurrent failure injection; a clean isolated soak is NOT VERIFIED.
> - The codebase is clean, reproducible, and independently buildable from source.
>
> **Suitable for:**
> ✅ Code review and independent audit engagement  
> ✅ Demonstration and educational use  
> ✅ Reproducible research builds  
> ✅ Further engineering development  
>
> **NOT suitable for:**
> ❌ Production deployment  
> ❌ Real privacy-sensitive communications  
> ❌ Public network exposure  
> ❌ Circumventing legal access controls

---

## 13. Commit Record

| Label | Full Commit SHA |
|-------|----------------|
| v0.3 milestone | `002193164feba86000d0673d954b2edbb55c9330` |
| v1.0 RC documentation commit | `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4` |
| v1.0 Clean-room validation commit | _Pending — see `V1_CLEAN_ROOM_VALIDATION_REPORT.md`_ |

---

*VEXREACH Private Relay v1.0 RC | Branch: `master` | Rustc: 1.93.1 | Corrected: 2026-11-30*
