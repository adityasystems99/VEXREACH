# VEXREACH Private Relay v1.0 — Release Candidate Report

**Project:** VEXREACH Private Relay  
**Version:** v1.0 Release Candidate  
**Branch:** `master` | **Commit:** `0021931`  
**Date:** 2026-11-29  
**Rustc:** `1.93.1 (01f6ddf75 2026-02-11)` | **Cargo:** `1.93.1`

> [!WARNING]
> This project is an **unaudited research prototype**. It has not been externally audited, does not defeat global traffic correlation, and must not be deployed for production privacy guarantees. All claims below are strictly `VERIFIED`, `VERIFIED OFFLINE`, `NOT VERIFIED`, or `BLOCKED`.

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
| Container hardening | `readOnlyRootFilesystem`, `drop: ["ALL"]`, UID 10001, `seccompProfile: RuntimeDefault` | ✅ VERIFIED |
| NetworkPolicy | Calico enforces directed hop-chain; 15/15 probes | ✅ VERIFIED |
| No Docker socket in containers | Verified in all Compose + K8s manifests | ✅ VERIFIED |
| Config size guard | 512 KiB TOML limit enforced | ✅ VERIFIED OFFLINE |

---

## 5. Test Results

### 5.1 Rust Checks (this sprint)

| Check | Result |
|-------|--------|
| `cargo fmt --all -- --check` | ✅ PASS (exit 0) |
| `cargo clippy --offline --workspace --all-targets -- -D warnings` | ✅ PASS (0 warnings) |
| `cargo test --offline --workspace` | ✅ PASS (all suites, 0 failures) |
| `cargo check --offline --locked --bins` | ✅ PASS |

### 5.2 Integration Tests

| Test | Scenarios | Result |
|------|-----------|--------|
| Docker Compose E2E | 10 scenarios (success, timeout, SSRF, oversized, concurrent) | ✅ 10/10 PASS |
| Docker Compose 11-scenario (failure injection) | Fail-closed × 4, restart × 3, Prometheus post-injection | ✅ 11/11 PASS |
| Kubernetes in-cluster traffic | 12 multi-hop traffic tests | ✅ 12/12 PASS |
| Calico NetworkPolicy probes | 15 live probe tests | ✅ 15/15 PASS |
| Pod-kill recovery | 3 pod-kill events | ✅ ≤5.34 s recovery |

### 5.3 Reliability Soak (v0.3)

| Metric | Value |
|--------|-------|
| Duration | 5,477 s (≈91 min) |
| Total OK requests | 50,544 |
| Auth failures | 0 |
| Circuit leaks | 0 |
| Total rekeys | 128,110 |
| Latency p50 | 7.47 ms |
| Peak memory | ~23 MiB |
| Unexpected errors | 4 (external — K8s pod-kill events) |

**Classification:** ✅ VERIFIED — 4 errors are external; no protocol defects.

### 5.4 Fuzzing (v0.3)

| Metric | Value |
|--------|-------|
| Total fuzz executions | 2,000,048 |
| Failures | 0 |
| Seeds covered | Config, HTTP, adversarial protocol, edge-case |
| Classification | ✅ VERIFIED OFFLINE |

---

## 6. Docker & Kubernetes Outcomes

| Item | Outcome |
|------|---------|
| Docker multi-stage build | Builder (Rust toolchain) separated from runtime (Debian slim) | ✅ |
| Docker binary stripping | Release binaries stripped before COPY into runtime stage | ✅ |
| Docker Compose 5-container topology | entry, middle, exit, demo-dest, relay-client on private bridge | ✅ |
| K8s Namespace isolation | `private-relay` namespace enforced | ✅ |
| K8s Deployments (Recreate) | Single replica per hop; no shared state across replicas | ✅ |
| K8s Secrets as projected volumes | No environment-variable secret injection | ✅ |
| K8s Prometheus scraping | Active scrape targets; all green | ✅ |
| K8s Grafana dashboards | 10 panels deployed and verified | ✅ |

---

## 7. Supply Chain Security

| Item | Outcome |
|------|---------|
| Cargo.lock packages | 81 total; all pinned |
| Duplicate crates at runtime | 0 |
| SPDX license compliance | 100% permissive (MIT / Apache-2.0 / ISC) |
| Embedded private keys in repo | 0 found by `git grep` |
| `cargo audit` (online CVE scan) | ❌ BLOCKED — offline environment |
| `cargo deny` | ❌ BLOCKED — offline environment |
| Debian runtime package inventory | 88 packages documented |

---

## 8. Documentation Deliverables

| Document | Purpose | Status |
|----------|---------|--------|
| [`docs/architecture/SYSTEM_ARCHITECTURE.md`](./architecture/SYSTEM_ARCHITECTURE.md) | Full architecture + 5 Mermaid diagrams | ✅ CREATED |
| [`docs/architecture/PROTOCOL_SPECIFICATION.md`](./architecture/PROTOCOL_SPECIFICATION.md) | Wire format values from source | ✅ CREATED |
| [`docs/architecture/THREAT_MODEL.md`](./architecture/THREAT_MODEL.md) | 10-threat matrix with status | ✅ CREATED |
| [`docs/architecture/SECURITY_ASSUMPTIONS.md`](./architecture/SECURITY_ASSUMPTIONS.md) | Full assumption inventory | ✅ CREATED |
| [`README.md`](../README.md) | Expanded — 13 sections, architecture diagram, all features | ✅ UPDATED |
| [`scripts/demo_v1.ps1`](../scripts/demo_v1.ps1) | 7-step automated demo script | ✅ CREATED |
| [`docs/V1_RELEASE_CHECKLIST.md`](./V1_RELEASE_CHECKLIST.md) | RC verification checklist | ✅ CREATED |

---

## 9. Demo Instructions

```powershell
cd private-relay

# Automated end-to-end demo (Docker Compose)
.\scripts\demo_v1.ps1

# Or use the existing demo script directly
.\demo\run-docker-demo.ps1

# Or local binary demo
.\demo\run-demo.ps1 -AutoStartStop
```

The `demo_v1.ps1` script runs:
1. Pre-flight checks (Docker, compose file)
2. Docker image build
3. Compose stack startup + readiness wait
4. Scenario A: successful 3-hop relay request
5. Log token verification (no PII leakage)
6. Scenario B: Prometheus metrics endpoint check
7. Scenario C: graceful SIGTERM shutdown
8. Teardown
9. Optional offline Rust unit tests

---

## 10. Remaining Limitations

| Limitation | Severity | Plan |
|------------|----------|------|
| No global traffic correlation resistance | CRITICAL | Requires mix network / cover traffic (future research) |
| Colluding relay deanonymization feasible | HIGH | Requires trusted relay selection (future) |
| `cargo audit` online CVE scan pending | MEDIUM | Run in online environment after sandbox restriction lifted |
| External cryptographic audit not performed | HIGH | Engage third-party auditor before any real deployment |
| No IP-based rate limiting | MEDIUM | Deferred to v1.1 |
| No circuit rotation post-DATA phase | LOW | Deferred to v1.1 |
| Exit→Destination is plaintext HTTP | MEDIUM | Application-layer TLS is application's responsibility |
| No formal verification of Noise handshake | HIGH | Out of scope for v1.0 |

---

## 11. Known Issues (from KNOWN_ISSUES.md)

The existing `KNOWN_ISSUES.md` documents:

- `KI-001` — Traffic correlation by colluding relays (unmitigated)
- `KI-002` — Global passive adversary timing analysis (unmitigated)
- `KI-003` — Single-replica limitation in K8s (by design)
- `KI-004` — `cargo audit` requires online environment (blocked)
- `KI-005` — TOCTOU in SSRF DNS check (not fully mitigated)
- `KI-006` — No external audit (gate for production)

---

## 12. Release Classification

> **RELEASE CANDIDATE WITH LIMITATIONS**
>
> **Classification rationale:**
> - All engineering verification gates for a research prototype are `VERIFIED` or `VERIFIED OFFLINE`
> - Two production-readiness gates remain open: online CVE scan (BLOCKED) and external audit (NOT VERIFIED)
> - The codebase is clean, reproducible, and independently buildable from source
> - All documented security controls are implemented and verified offline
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

## 13. Commit History (RC Sprint)

| Commit | Message |
|--------|---------|
| `0021931` | feat(private-relay): strengthen cryptographic assurance and operational resilience |
| `4911471` | feat(private-relay): add advanced fuzzing crypto reliability and performance engineering |
| `0f1bed5` | feat(private-relay): complete days 8-10 deployment resilience and observability |
| RC commit | release(private-relay): prepare v1.0 release candidate _(pending)_ |

---

*VEXREACH Private Relay v1.0 RC | Branch: `master` | Rustc: 1.93.1 | 2026-11-29*
