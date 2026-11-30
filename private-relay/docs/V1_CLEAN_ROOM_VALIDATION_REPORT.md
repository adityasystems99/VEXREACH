# VEXREACH Private Relay v1.0 — Clean-Room Validation Report

**Classification:** `V1_CLEAN_ROOM_VALIDATION_REPORT`  
**Repository:** `https://github.com/adityasystems99/VEXREACH`  
**Branch:** `master`  
**Validated Commit (full SHA):** `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`  
**Validation Date:** 2026-11-30  
**Validator role:** Independent senior Rust systems engineer / release validation engineer

> [!WARNING]
> This report validates reproducibility and documentation accuracy. It does **not** constitute a security audit, penetration test, or production readiness assessment.

---

## A. Executive Summary

| Item | Value |
|------|-------|
| Validated repository | `adityasystems99/VEXREACH` |
| Validated branch | `master` |
| Validated HEAD (full SHA) | `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4` |
| v0.3 historical commit | `002193164feba86000d0673d954b2edbb55c9330` |
| Validation date | 2026-11-30 |
| Final reproducibility classification | **REPRODUCIBLE WITH LIMITATIONS** |

**Key findings:**

1. All Rust checks (fmt, clippy, 72 tests, check, release build) pass in a clean-room build.
2. Docker engine and Kubernetes cluster are unavailable in the validation environment — live integration tests are BLOCKED.
3. The v1.0 RC report incorrectly identified the v0.3 commit as the v1.0 commit — **corrected**.
4. The soak test ran for 5,477 s (not 1,800 s clean) with 4 unexpected errors under concurrent failure injection — documentation **corrected** to reflect this accurately.
5. The RC report claimed "72 tests" and the checklist listed ~42 — reconciled: actual fresh count is **72 individual tests**, confirming the higher figure was correct.
6. The demo script implements 3 scenarios (not 4 as the header comment stated) — **corrected** in checklist and RC report.
7. No secrets, generated binaries, or private keys are staged or committed.
8. Historical engineering reports (v0.2, v0.3) are preserved; none were rewritten.

---

## B. Environment

| Item | Value |
|------|-------|
| OS | Microsoft Windows NT 10.0.26300.0 (Windows 11) |
| Rustc | `1.93.1 (01f6ddf75 2026-02-11)` |
| Cargo | `1.93.1 (083ac5135 2025-12-15)` |
| Docker CLI | v29.5.3 — installed; engine **not running** |
| Docker engine | ❌ Not available (`pipe/docker_engine` not found) |
| kubectl | Installed; `~/.kube/config` permission error — cluster **not available** |
| Kubernetes cluster | ❌ Not available (kubeconfig access denied) |
| Network access (sandbox) | ❌ Blocked (TLS: `SEC_E_UNTRUSTED_ROOT`) — online tools require bypass |
| Workspace | `c:\Users\KIIT\OneDrive\Desktop\new one\private-relay` |

**Dependency restrictions:** `cargo audit` and `cargo deny` blocked due to offline sandbox. Git push to GitHub requires sandbox bypass for TLS.

---

## C. Git Safety and Repository State

### Initial State (before any modifications)

```
Branch: master
HEAD:   cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4
Status: 1 modified file (scripts/demo_v1.ps1 — BOM character diff only, cosmetic)
Untracked: ../relay-launch/, ../relay-site/..., ../relay-web/, ../vexreach-web/
           (all outside private-relay/ — not touched)
```

**Pre-existing modification details:**
- `scripts/demo_v1.ps1`: diff shows only BOM (`\xEF\xBB\xBF`) removal on line 1 — a cosmetic line-ending/encoding difference introduced by the editor. No functional change.

### Safety Gate Outcome

- No user data was overwritten.
- No staged files were unstaged or discarded.
- No unrelated files were staged.
- No commits were created before the initial state was recorded.
- All modifications in this validation are limited to documentation files within `private-relay/`.

### Files Modified in This Validation

| File | Change |
|------|--------|
| `docs/V1_RELEASE_CANDIDATE_REPORT.md` | Corrected commit references, soak evidence, test count, demo script, evidence classifications |
| `docs/V1_RELEASE_CHECKLIST.md` | Corrected commit references, soak evidence, test count, demo scenarios, evidence classifications |
| `docs/V1_CLEAN_ROOM_VALIDATION_REPORT.md` | **New file** — this document |

**No implementation code was modified. No historical reports were altered.**

---

## D. Clean Build Results

All commands executed from: `c:\Users\KIIT\OneDrive\Desktop\new one\private-relay`  
Environment: offline (no network access in sandbox)

| Command | Result | Exit code | Evidence / blocker |
|---------|--------|-----------|-------------------|
| `cargo fmt --all -- --check` | ✅ PASS | 0 | Offline; no diff output |
| `cargo clippy --offline --workspace --all-targets -- -D warnings` | ✅ PASS | 0 | Only `hard linking` warnings (OneDrive filesystem — cosmetic); 0 lint warnings |
| `cargo test --offline --workspace` | ✅ PASS | 0 | 72 tests, 0 failures, 0 ignored |
| `cargo check --offline --locked --bins` | ✅ PASS | 0 | All 6 crates checked |
| `cargo build --release --locked` | ✅ PASS | 0 | Finished in 30.28 s |

**Warnings observed (non-blocking):**

- `warning: hard linking files in the incremental compilation cache failed. copying files instead.` — This is a known OneDrive filesystem limitation (no hardlink support). It affects build performance, not correctness. Observed in all Cargo commands; not counted as lint warnings.

---

## E. Tests

### Fresh Test Results (2026-11-30)

**Command:** `cargo test --offline --workspace`  
**Result:** 72 individual test cases, **0 failures**, 0 ignored  
**Exit code:** 0

| Test suite | Tests | Failures | Key test names |
|-----------|-------|---------|----------------|
| `cli` integration | 5 | 0 | `multi_process_os_three_hop_demo_and_failure_scenarios`, `cli_readiness_probes_and_secret_file_separation_e2e` |
| `fuzz_http` | 1 | 0 | `fuzz_http_response_parser_and_url_invariants` |
| `e2e_relay` | 11 | 0 | SSRF, oversized, timeout, tampered frame, rekey, log redaction |
| `multireplica_prototype` | 1 | 0 | `multireplica_prototype_isolated_routing_identity_pinning_and_failover` |
| `resilience` | 6 | 0 | SIGTERM drain, fail-closed, concurrency ramp, restart |
| `crypto_tests` | 6 | 0 | AEAD tamper, hop/link handshake, 3-hop roundtrip, rekey sync |
| `crypto_invariant_fuzz` | 2 | 0 | Malformed wire input, Noise handshake fuzz |
| `key_lifecycle_tests` | 3 | 0 | DH scrub, AEAD key scrub, hash state scrub |
| `rekey_stress` | 1 | 0 | 10 nonce/protocol scenarios |
| `fuzz_config_tests` | 2 | 0 | TOML parse, secret file boundary |
| `network_tests` | 7 | 0 | SSRF policy, TCP link, config validation, mid-frame cancellation |
| `tcp_rekey_tests` | 2 | 0 | Rekey flood rejection, bidirectional rekey |
| `protocol_adversarial` | 5 | 0 | Control cells, allocation guards, oversized plaintext, chunking |
| `protocol_tests` | 10 | 0 | Cell encode/decode, frame invariants, hop roundtrips, state transitions |
| `engine::tests` | 1 | 0 | `outbound_link_demuxer_evicts_full_circuit_without_breaking_sibling` |
| `metrics_endpoint` | 1 | 0 | `metrics_endpoint_exposes_prometheus_text_format` |
| `relay_integration` | 8 | 0 | Shutdown, circuit limits, SSRF enforcement, timeout, concurrent connections |
| **Total** | **72** | **0** | |

### Historical Count Reconciliation

| Source | Claim | Verdict |
|--------|-------|---------|
| `KNOWN_ISSUES.md` (KI-06) | "72/72 Rust tests" | ✅ Confirmed accurate — 72 individual tests verified freshly |
| v0.3 integrated report (suite summary) | "54 tests" | Refers to a subset of test binaries enumerated in the v0.3 sprint environment; difference is test-binary scope |
| Prior v1.0 checklist breakdown | "~42 tests" | Incomplete suite enumeration — not the total. The checklist breakdown was partially filled; the total 72 was always correct |
| **Fresh clean-room count (2026-11-30)** | **72** | **Definitive** |

---

## F. End-to-End Demo

**Script:** `.\scripts\demo_v1.ps1`  
**Clean-room execution status:** ❌ **BLOCKED** — Docker daemon not running.

The script's preflight check (`docker info`) fails immediately when Docker engine is not running, and exits gracefully with an informative error. No containers were started. No side effects occurred.

### Script Analysis (Inspection-Based)

The script was fully inspected. It implements:

| Step | Description | Requires Docker |
|------|-------------|----------------|
| 0 | Pre-flight: check `docker` CLI + daemon, check `docker-compose.yml` exists | Yes — exits if daemon down |
| 1 | Build Docker image: `docker build -t private-relay:v0.1 .` | Yes |
| 2 | Start Compose stack: `docker compose up -d` + readiness wait | Yes |
| 3 | **Scenario A** — `docker compose run --rm relay-client` + log PII check | Yes |
| 4 | **Scenario B** — `Invoke-WebRequest http://localhost:9091/metrics` (graceful skip) | Yes |
| 5 | **Scenario C** — `docker compose stop relay-entry` + state check + restart | Yes |
| 6 | Teardown: `docker compose down --remove-orphans` | Yes |
| 7 | Optional: `cargo test --offline --workspace` | No |

**Scenario coverage — reconciliation with header comment:**

> The script header states: *"exercises 4 scenarios (success, timeout, SSRF, oversized)"*  
> This comment is **inaccurate**. The script implements 3 scenarios: A (success), B (metrics), C (graceful shutdown). Timeout, SSRF, and oversized payload are not script scenarios. They are covered by Rust unit tests (freshly verified — see Section E).

**Correction applied:** The RC report and checklist now accurately describe only the 3 implemented scenarios.

---

## G. Docker

| Item | Result |
|------|--------|
| Docker CLI installed | ✅ v29.5.3 |
| Docker engine running | ❌ Not running (`pipe/docker_engine` not found) |
| `docker compose config` | ❌ BLOCKED — engine required |
| `docker compose build` | ❌ BLOCKED — engine required |
| Integration demo (`demo/run-docker-demo.ps1`) | ❌ BLOCKED |
| Container security settings | ✅ VERIFIED OFFLINE (manifest inspection: `readOnlyRootFilesystem`, `drop: ["ALL"]`, UID 10001, `seccompProfile: RuntimeDefault`, no Docker socket mount) |
| Docker Compose topology | ✅ VERIFIED OFFLINE (5 services: relay-entry:9101, relay-middle:9102, relay-exit:9103, demo-dest:9200, relay-client) |

**Historical Docker evidence (v0.3 sprint, not re-verified):**
- 10/10 Docker Compose E2E scenarios passed.
- 11/11 failure-injection scenarios passed.
- Multi-stage image built; binary stripped.

---

## H. Kubernetes

| Item | Result |
|------|--------|
| `kubectl kustomize k8s/` (offline manifest render) | ✅ VERIFIED OFFLINE — manifests render; Namespace, Deployments, Services, NetworkPolicy, Prometheus, Grafana resources all present |
| `kubectl kustomize k8s/` output | First resource: Namespace `private-relay` with `pod-security.kubernetes.io/enforce: restricted` |
| K8s cluster available | ❌ BLOCKED — `~/.kube/config` permission error |
| API server validation | ❌ BLOCKED |
| Live deployment | ❌ BLOCKED |
| NetworkPolicy enforcement | ❌ BLOCKED |
| Prometheus targets | ❌ BLOCKED |
| Grafana availability | ❌ BLOCKED |

**Historical K8s evidence (v0.3 sprint, not re-verified):**
- kind v1.32.2 + Calico v3.29.1 live deployment.
- 12/12 in-cluster multi-hop traffic tests.
- 15/15 Calico NetworkPolicy probes.
- Pod-kill recovery ≤ 5.34 s.
- Prometheus all-green post-failure-injection.

---

## I. Evidence-Integrity Findings

### Finding I-01 — CRITICAL: RC Report Used Short Commit SHA and Incorrect Label

**Severity:** CRITICAL  
**Affected file:** `docs/V1_RELEASE_CANDIDATE_REPORT.md`  
**Claim:** Header showed `Commit: 0021931` — the v0.3 commit — without the full SHA or the distinction between v0.3 and v1.0 RC commits.  
**Evidence source:** `git rev-parse HEAD` → `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`  
**Remediation:** RC report updated with full SHAs for both v0.3 (`002193164feba86000d0673d954b2edbb55c9330`) and v1.0 RC (`cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`) commits.  
**Status:** ✅ RESOLVED

---

### Finding I-02 — HIGH: Soak Test Described as Clean 30-Minute Soak

**Severity:** HIGH  
**Affected files:** `docs/V1_RELEASE_CANDIDATE_REPORT.md`, `docs/V1_RELEASE_CHECKLIST.md`  
**Claim:** B-01 stated "30-min soak test (clean, no concurrent failure injection)" — VERIFIED.  
**Evidence source:** `docs/V03_EXTENDED_RELIABILITY_REPORT.md` — actual elapsed 5,477 s, concurrent failure injection, 4 unexpected errors, 4 connection drops at final tick.  
**Remediation:** Both documents corrected. Soak evidence now labelled `HISTORICAL EVIDENCE (qualified)`. Clean isolated 1,800 s soak marked `NOT VERIFIED`. Concurrency and error details explicitly stated.  
**Status:** ✅ RESOLVED

---

### Finding I-03 — MEDIUM: Test Count Inconsistency (72 vs ~42 in checklist)

**Severity:** MEDIUM  
**Affected file:** `docs/V1_RELEASE_CHECKLIST.md` (suite breakdown)  
**Claim:** Suite breakdown totalled ~42; total claimed "72 tests".  
**Evidence source:** Fresh `cargo test --offline --workspace` output — 72 individual tests confirmed.  
**Root cause:** The checklist breakdown was partially enumerated, omitting many suites. The "72 tests" total was always correct (also confirmed by KNOWN_ISSUES.md KI-06). The breakdown was not the actual total.  
**Remediation:** Checklist now contains the complete 17-row suite breakdown summing to exactly 72.  
**Status:** ✅ RESOLVED

---

### Finding I-04 — MEDIUM: Demo Script Scenario Count Mismatch

**Severity:** MEDIUM  
**Affected files:** `scripts/demo_v1.ps1` header, `docs/V1_RELEASE_CANDIDATE_REPORT.md`, `docs/V1_RELEASE_CHECKLIST.md`  
**Claim:** Script header says "exercises 4 scenarios (success, timeout, SSRF, oversized)"; checklist A-08 counted 10 Docker Compose scenarios.  
**Evidence source:** Script inspection — 3 scenarios implemented (A: success + PII check, B: Prometheus, C: graceful shutdown). Timeout/SSRF/oversized are Rust unit tests, not script scenarios.  
**Remediation:** RC report and checklist corrected. Script header comment not modified (cosmetic only; not a code change). Both documents now describe exactly what the script implements.  
**Status:** ✅ RESOLVED (documentation corrected; script header retained as-is)

---

### Finding I-05 — LOW: Docker and Kubernetes Claims Not Re-Verified in Clean-Room

**Severity:** LOW  
**Affected files:** `docs/V1_RELEASE_CANDIDATE_REPORT.md`, `docs/V1_RELEASE_CHECKLIST.md`  
**Claim:** Docker and K8s items labelled `VERIFIED` without noting they are from v0.3 sprint.  
**Evidence source:** Current environment — Docker engine not running, K8s kubeconfig permission error.  
**Remediation:** All Docker and K8s live integration items now labelled `HISTORICAL EVIDENCE` in both corrected documents.  
**Status:** ✅ RESOLVED

---

### Finding I-06 — LOW: BOM in demo_v1.ps1 (cosmetic)

**Severity:** LOW (cosmetic)  
**Affected file:** `scripts/demo_v1.ps1`  
**Description:** File has a BOM (`\xEF\xBB\xBF`) at byte 0 that the editor removed, creating a dirty working tree entry. The diff is a single character on line 1.  
**Remediation:** Not fixed — the BOM is cosmetic and removing it would constitute an unnecessary modification of a committed file. The dirty working-tree entry does not affect reproducibility.  
**Status:** 🔵 NOTED (not fixed; not staged)

---

### Finding I-07 — INFORMATIONAL: `cargo audit` and `cargo deny` Permanently Blocked Offline

**Severity:** INFORMATIONAL  
**Affected files:** Checklist D-05, D-06; RC report §8  
**Description:** These tools require an online advisory database. Offline environment prevents any execution. This is a persistent blocker until the project is built in an online environment.  
**Remediation:** Both documents clearly mark these as BLOCKED with the specific reason. No workaround exists offline.  
**Status:** ✅ DOCUMENTED (BLOCKED — no fix possible in this environment)

---

## J. Security and Supply-Chain Status

| Item | Current Status |
|------|---------------|
| External cryptographic audit | ❌ NOT VERIFIED — not performed; required before production |
| Independent penetration testing | ❌ NOT VERIFIED — not performed; required before production |
| Cargo advisory scan (`cargo audit`) | ❌ BLOCKED — offline environment |
| `cargo deny` license/ban checks | ❌ BLOCKED — offline environment |
| Formal verification of Noise handshake | ❌ NOT VERIFIED — out of scope for v1.0 |
| DNS/SSRF TOCTOU assumption | ⚠️ PARTIAL — post-DNS IP check implemented; limited to `resolved[0]` and OS resolver integrity (KI-05) |
| Global timing/volume correlation | ❌ UNMITIGATED — no cover traffic or dummy cells |
| Colluding relay deanonymization | ⚠️ PARTIAL — requires ≥1 honest relay; no enforcement mechanism |
| Key rotation runbook | ❌ NOT VERIFIED — `relay-keygen` exists; no operational runbook drafted or tested |
| Multi-replica deployment capability | ⚠️ PARTIAL — single-replica enforced in v1.0; prototype test exists (`KI-10`); production K8s horizontal scaling NOT implemented |
| Exit→Destination TLS | ⚠️ NOT IMPLEMENTED — plaintext HTTP; application's responsibility |
| Embedded secrets in repo | ✅ VERIFIED — 0 found (clean-room scan) |
| SPDX license compliance | HISTORICAL EVIDENCE — 100% permissive (v0.3 sprint) |

---

## K. Reproduction Instructions

**Prerequisites (verified in clean-room environment):**
- Rust 1.70+ (tested: 1.93.1) — `rustup.rs`
- Cargo in PATH
- Windows 10/11 or Linux/macOS (commands below use PowerShell)
- Docker Desktop running (for demo script) — **not required for Rust checks**

**Step 1 — Clone and enter directory:**
```powershell
git clone https://github.com/adityasystems99/VEXREACH.git
cd VEXREACH\private-relay
git checkout master
git rev-parse HEAD
# Expected: cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4
```

**Step 2 — Verify Git state:**
```powershell
git status
# Expected: "nothing to commit, working tree clean" (aside from BOM cosmetic diff)
```

**Step 3 — Run all Rust checks (verified offline):**
```powershell
cargo fmt --all -- --check
# Expected exit: 0

cargo clippy --offline --workspace --all-targets -- -D warnings
# Expected exit: 0, 0 lint warnings (hard-link warnings are filesystem cosmetic)

cargo test --offline --workspace
# Expected exit: 0, 72 tests, 0 failures

cargo check --offline --locked --bins
# Expected exit: 0

cargo build --release --locked
# Expected exit: 0, produces binaries in target/release/
```

**Step 4 — Kubernetes manifest validation (offline, kubectl required):**
```powershell
kubectl kustomize k8s/
# Expected: renders all YAML resources without error
```

**Step 5 — Demo script (requires Docker engine running):**
```powershell
.\scripts\demo_v1.ps1
# Runs: Docker build → Compose up → Scenario A (success) → B (metrics) → C (shutdown) → teardown → optional Rust tests
# Note: will abort at pre-flight if Docker daemon is not running
```

**Step 6 — Alternative Docker Compose demo:**
```powershell
.\demo\run-docker-demo.ps1
# Runs 10 E2E scenarios (from v0.3 sprint — not independently verified in clean-room)
```

> [!NOTE]
> Commands in Steps 1–4 are VERIFIED in the clean-room environment (2026-11-30).  
> Commands in Steps 5–6 require Docker engine and are based on HISTORICAL EVIDENCE from the v0.3 sprint.

---

## L. Final Classification

> **REPRODUCIBLE WITH LIMITATIONS**
>
> **Classification rationale:**
>
> - All 5 Rust build/check commands complete successfully from a clean offline environment using the pinned `Cargo.lock`.
> - 72 individual test cases pass with 0 failures, covering cryptographic correctness, SSRF enforcement, log redaction, graceful shutdown, protocol resilience, and end-to-end circuit lifecycle.
> - The release build (`cargo build --release --locked`) produces all 6 binaries.
> - Kubernetes manifests render correctly offline.
>
> **Limitations preventing REPRODUCIBLE classification:**
>
> - Live Docker integration tests BLOCKED (engine not running).
> - Live Kubernetes deployment BLOCKED (kubeconfig permission error).
> - Demo script BLOCKED (requires Docker engine).
> - Online dependency scan (`cargo audit`, `cargo deny`) BLOCKED.
> - Clean isolated 1,800-second soak NOT VERIFIED.
>
> The core Rust workspace is independently and freshly reproducible. Infrastructure-dependent tests (Docker, K8s) rely on historical evidence from the v0.3 sprint.

---

## Release Classification (Unchanged)

> **RELEASE CANDIDATE WITH LIMITATIONS**
>
> This project is an engineering research prototype. All Rust engineering gates pass in a fresh clean-room build. External audit, online CVE scan, and clean isolated soak remain open. Not production-ready. Not externally audited. Does not defeat global traffic correlation.

---

*VEXREACH Private Relay v1.0 Clean-Room Validation Report | 2026-11-30 | Commit: `cba2a2f942eadb2fea8401b17bc1b8e97a8c46c4`*
