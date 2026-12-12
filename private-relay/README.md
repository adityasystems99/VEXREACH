# Private Relay

A research-grade, **3-hop privacy-preserving relay overlay** written entirely in Rust.

```
Client → Entry Relay → Middle Relay → Exit Relay → Destination
```

Each hop performs a **Noise Protocol** handshake (`Noise_NK` for onion circuits, `Noise_IK` for persistent link sessions) with **ChaCha20-Poly1305** authenticated encryption layered at every hop. No single relay node sees both the sender identity and the final destination.

> **Status: v1.0 Release Candidate — Research Prototype**  
> Not externally audited. Not production-ready. Does not defeat global traffic correlation.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Key Features](#key-features)
4. [Technology Stack](#technology-stack)
5. [Security Design](#security-design)
6. [Repository Structure](#repository-structure)
7. [Build & Installation](#build--installation)
8. [Quick Start](#quick-start)
9. [Testing](#testing)
10. [Docker & Kubernetes](#docker--kubernetes)
11. [Observability](#observability)
12. [Known Limitations](#known-limitations)
13. [Documentation Index](#documentation-index)
14. [Security Disclaimer](#security-disclaimer)

---

## Overview

Private Relay is an engineering research project demonstrating how a fixed 3-hop relay topology can separate client identity from destination address using layered Noise Protocol handshakes. It is built to be:

- **Auditable** — all cryptographic logic lives in clearly scoped crates
- **Observable** — zero-PII Prometheus metrics and Grafana dashboards
- **Deployable** — Docker Compose (5-container topology) and Kubernetes (Kustomize + Calico)
- **Testable** — 84 Rust unit & integration tests, 2 M+ fuzz executions, 30-min soak test, Docker Compose E2E

---

## Architecture

```
┌────────────┐    Noise_NK circuit (3-layer onion)    ┌────────────┐
│   Client   │ ──────────────────────────────────────► │   Entry    │
│relay-client│                                         │relay-entry │
└────────────┘                                         │  :9101     │
                                                       └─────┬──────┘
                                               Noise_IK link │
                                                       ┌─────▼──────┐
                                                       │   Middle   │
                                                       │relay-middle│
                                                       │  :9102     │
                                                       └─────┬──────┘
                                               Noise_IK link │
                                                       ┌─────▼──────┐
                                                       │    Exit    │
                                                       │ relay-exit │
                                                       │  :9103     │
                                                       └─────┬──────┘
                                                 HTTP (SSRF-guarded) │
                                                       ┌─────▼──────┐
                                                       │Destination │
                                                       │ demo-dest  │
                                                       │  :9200     │
                                                       └────────────┘
```

For the full architecture with Mermaid diagrams, see [docs/architecture/SYSTEM_ARCHITECTURE.md](./docs/architecture/SYSTEM_ARCHITECTURE.md).

---

## Key Features

| Feature | Detail |
|---------|--------|
| **3-hop onion routing** | Telescopic `Noise_NK` circuit; Entry sees client, Exit sees destination, neither sees both |
| **Link-layer encryption** | `Noise_IK` between relay pairs; independent session keys per link |
| **Layered AEAD** | ChaCha20-Poly1305 applied at every hop |
| **Deterministic nonces** | Sequential counters — no CSPRNG-failure nonce-reuse risk |
| **Automatic rekeying** | Periodic link rekey (D-09); 128,110 rekeys verified in 30-min soak |
| **SSRF guard** | Exit relay blocks RFC1918, loopback, link-local, cloud-metadata IPs **after DNS resolution** |
| **Key material zeroization** | `ZeroizingCryptoResolver` wipes DH keys + AEAD keys + hash state on `Drop` |
| **Zero-PII observability** | Prometheus metrics expose only counters/gauges; no IPs, URLs, or keys logged |
| **Container security** | `readOnlyRootFilesystem`, `drop: ["ALL"]`, `runAsNonRoot`, `seccompProfile: RuntimeDefault` |
| **K8s NetworkPolicy** | Calico enforces directed hop-chain traffic; no bypass paths |

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Language | Rust 1.93.1 |
| Async runtime | Tokio (multi-threaded) |
| Noise Protocol | `snow` crate — `Noise_NK` + `Noise_IK` |
| AEAD | ChaCha20-Poly1305 (via `snow` / `chacha20poly1305`) |
| Key exchange | X25519 |
| Key derivation | HKDF-SHA256 |
| Memory safety | `zeroize` crate — volatile-write zeroing |
| Serialization | `serde` + `toml` |
| Containerization | Docker (multi-stage build, distro-based Debian slim) |
| Orchestration | Kubernetes (Kustomize), `kind` v1.32.2, Calico v3.29.1 |
| Observability | Prometheus + Grafana (10-panel dashboard) |
| Testing | `cargo test`, property-based fuzzing, `cargo clippy`, `cargo fmt` |

---

## Security Design

The security design is documented in full at:

- **[SECURITY_DESIGN.md](./SECURITY_DESIGN.md)** — Primitive selection, HKDF key separation, link rekeying, nonce policy, SSRF rules, log redaction
- **[docs/architecture/THREAT_MODEL.md](./docs/architecture/THREAT_MODEL.md)** — 10-threat matrix with mitigated / partial / unmitigated status
- **[docs/architecture/SECURITY_ASSUMPTIONS.md](./docs/architecture/SECURITY_ASSUMPTIONS.md)** — Network, operator, client, cryptographic, and infrastructure assumptions
- **[THREAT_MODEL.md](./THREAT_MODEL.md)** — Day-7 threat analysis (original)
- **[SECURITY_REVIEW.md](./SECURITY_REVIEW.md)** — Day-3 internal security review

**Key security controls:**

1. No IP addresses, destinations, or key bytes appear in logs or metrics
2. All session keys are zeroed on `Drop` via `ZeroizingCryptoResolver`
3. SSRF enforcement at the Exit relay checks the resolved IP (not just hostname)
4. Kubernetes containers run as UID 10001 with read-only root filesystem
5. No Docker socket mounted into application containers

---

## Repository Structure

```
private-relay/
├── crates/
│   ├── protocol/      # Cell encoding/decoding, 600B frame format, replay protection
│   ├── crypto/        # HopSession, LinkSession, ZeroizingCryptoResolver, HKDF
│   ├── network/       # TcpTransport, FrameCodec, connection management
│   ├── relay/         # relay-entry, relay-middle, relay-exit binaries + engine
│   ├── client/        # Onion circuit client implementation
│   ├── cli/           # relay-keygen, demo-dest, soak harness, examples
│   └── intelligence/  # LLM observability assistant, privacy redaction, incident correlation
├── demo/
│   ├── run-docker-demo.ps1   # Docker Compose E2E demo (Windows PowerShell)
│   ├── run-demo.ps1          # Local binary demo (Windows)
│   └── README.md             # Manual setup guide
├── k8s/                      # Kubernetes Kustomize manifests
│   ├── kustomization.yaml
│   ├── namespace.yaml
│   ├── service-accounts.yaml     # Dedicated least-privilege ServiceAccounts
│   ├── pod-disruption-budgets.yaml # High-availability eviction protection (PDBs)
│   ├── network-policy.yaml   # Calico NetworkPolicy (hop-chain enforcement)
│   ├── alerts-prometheus.yaml    # Active Prometheus alerting rules ConfigMap
│   ├── observability-prometheus.yaml
│   ├── observability-grafana.yaml
│   ├── *-deployment.yaml     # entry, middle, exit Deployments
│   ├── *-service.yaml        # ClusterIP services
│   ├── keygen-job.yaml       # Key generation Job
│   └── secrets.example.yaml  # Secret template (never commit real keys)
├── scripts/
│   └── demo_v1.ps1           # v1.0 end-to-end demo script (this sprint)
├── docs/
│   ├── architecture/         # v1.0 RC architecture documents
│   │   ├── SYSTEM_ARCHITECTURE.md
│   │   ├── PROTOCOL_SPECIFICATION.md
│   │   ├── THREAT_MODEL.md
│   │   └── SECURITY_ASSUMPTIONS.md
│   ├── V03_*/                # v0.3 engineering reports
│   ├── V02_*/                # v0.2 engineering reports
│   └── DAY_*/                # Days 5–10 reports
├── Dockerfile                # Multi-stage Rust build
├── docker-compose.yml        # 5-container topology
├── Cargo.toml                # Workspace root
├── Cargo.lock                # Pinned dependency tree (81 packages)
├── ARCHITECTURE.md           # Original architecture + Mermaid diagrams
├── PROTOCOL_SPEC.md          # Wire protocol specification
├── SECURITY_DESIGN.md        # Cryptographic design decisions
├── THREAT_MODEL.md           # Day-7 threat model
├── KNOWN_ISSUES.md           # Open limitations
└── ROADMAP.md                # Phase roadmap
```

---

## Build & Installation

### Prerequisites

- **Rust 1.70+** (tested on 1.93.1) — install via [rustup.rs](https://rustup.rs)
- **Docker Desktop** (for containerized demo) — [docker.com](https://www.docker.com/products/docker-desktop)
- **kubectl + kind** (for Kubernetes demo) — optional

### Build All Binaries

```powershell
cd private-relay
cargo build --release
```

Binaries are placed in `target/release/`:
- `relay-entry` — Entry relay node
- `relay-middle` — Middle relay node
- `relay-exit` — Exit relay node
- `relay-client` — Onion circuit client
- `relay-keygen` — X25519 keypair generator
- `demo-dest` — Test destination HTTP server

### Generate Keys

```powershell
cargo run --release --bin relay-keygen -- --split-dirs --key-file-path keys/
```

Creates `keys/entry.toml`, `keys/middle.toml`, `keys/exit.toml` with X25519 keypairs.

> [!CAUTION]
> Never commit generated key files. They are listed in `.gitignore`.

### Build Docker Image

```powershell
docker build -t private-relay:v0.1 .
```

---

## Quick Start

### Option A — Automated Docker Compose Demo (Recommended)

```powershell
cd private-relay
.\demo\run-docker-demo.ps1
```

Spins up `demo-dest`, `relay-exit`, `relay-middle`, `relay-entry`, and `relay-client` as a 5-container stack on a private Docker bridge network. Runs 10 scenarios, verifies log tokens, then tears down.

### Option B — v1.0 End-to-End Demo Script

```powershell
cd private-relay
.\scripts\demo_v1.ps1
```

Runs build → start → Scenario A (success) → Scenario B (Prometheus) → Scenario C (graceful shutdown) → teardown → optional unit tests.

### Option C — Local Binary Demo (Windows)

```powershell
cd private-relay
.\demo\run-demo.ps1 -AutoStartStop
```

Launches all relay binaries as Windows OS processes.

---

## Testing

### Unit Tests

```powershell
cargo test --offline --workspace
```

Expected (verified 2026-12-11, 7 crates incl. `intelligence`): **89 passed, 0 failed, 0 ignored** with `cargo test --workspace --locked`. Historical: 72 tests at v1.0 RC commit `0021931` (6 crates).

### Format Check

```powershell
cargo fmt --all -- --check
```

### Linting

```powershell
cargo clippy --offline --workspace --all-targets -- -D warnings
```

### Fuzz Tests

```powershell
cargo test --offline --workspace --test fuzz_config_tests
```

Property-based fuzzing harness in `crates/network/tests/fuzz_config_tests.rs`.  
Full offline mutation fuzz: **2,000,048 executions, 0 failures** (see `docs/V03_ADVANCED_FUZZING_REPORT.md`).

### Soak Test (30-min reliability)

```powershell
cargo run --offline --release --example v02_soak -- --duration 1800
```

v0.3 soak results: 50,544 OK requests, 128,110 rekeys, 0 auth failures, 0 circuit leaks, p50=7.47ms, ~23 MiB memory bounded.

### Docker Compose Integration

```powershell
.\demo\run-docker-demo.ps1
```

**12/12 E2E scenarios** verified in v0.3.

---

## Docker & Kubernetes

### Docker Compose

```powershell
# Start the full stack
docker compose up -d

# View logs
docker compose logs -f relay-entry

# Tear down
docker compose down --remove-orphans
```

### Kubernetes (kind cluster)

```powershell
# Create a local kind cluster
kind create cluster --name private-relay

# Deploy with Kustomize
kubectl apply -k k8s/

# Check pods
kubectl -n private-relay get pods

# Apply Calico NetworkPolicy
kubectl apply -f k8s/network-policy.yaml

# Port-forward Prometheus
kubectl -n private-relay port-forward svc/prometheus 9090:9090

# Provision Grafana admin credentials (random, never committed), then port-forward
pwsh scripts/new-grafana-admin-secret.ps1 -ShowPassword
kubectl -n private-relay port-forward svc/grafana 13000:3000   # http://127.0.0.1:13000
```

**Kubernetes verification results (v0.3):**
- `kubectl kustomize k8s/` ✅ VERIFIED OFFLINE
- Pod-kill recovery ≤ 5.34 s ✅ VERIFIED
- Calico NetworkPolicy enforcement ✅ VERIFIED (15/15 probes)

---

## Observability

| Signal | Endpoint | Key Metrics |
|--------|----------|-------------|
| Prometheus | `:9091/metrics` per relay | `private_relay_requests_total`, `private_relay_requests_{success,failed}_total`, `private_relay_active_circuits`, `private_relay_link_rekeys_total`, `private_relay_ssrf_denials_total`, `private_relay_destination_denials_total{reason}`, `private_relay_request_duration_seconds` (histogram), `private_relay_process_uptime_seconds` |
| Grafana | `kubectl port-forward svc/grafana 13000:3000` → `http://127.0.0.1:13000` | 10-panel dashboard — health, active circuits, SSRF denials, process uptime, request/error/timeout rates, traffic, links & circuits, exit latency p50/p95. Credentials: `scripts/new-grafana-admin-secret.ps1` |
| Logs | stdout (JSON) | `info`/`warn`/`error` levels; all IP/URL/key fields replaced with `[REDACTED]` |

**Privacy guarantee:** No client IP addresses, destination URLs, circuit identifiers, or key material appear in metrics or logs.

---

## Known Limitations

| Limitation | Severity | Status |
|------------|----------|--------|
| No traffic timing/volume obfuscation | CRITICAL | Out of scope — no cover traffic |
| Colluding relay deanonymization | HIGH | Partial — fixed 3-hop requires at least 1 honest relay |
| No IP-based rate limiting | MEDIUM | Deferred to future versions |
| No external cryptographic audit | HIGH | NOT PERFORMED — required before real deployment |
| `cargo audit` / `cargo deny` blocked offline | MEDIUM | BLOCKED — requires online environment |
| No multi-replica state sharing | MEDIUM | By design — single-replica per hop in v1.0 |
| Exit→Destination is plaintext HTTP | MEDIUM | Application-layer TLS is the application's responsibility |

See [KNOWN_ISSUES.md](./KNOWN_ISSUES.md) for the full issues log.

---

## Documentation Index

### Production Engineering Deliverables

| Document | Purpose |
|----------|---------|
| [docs/PRODUCTION_READINESS_GAP_ASSESSMENT.md](./docs/PRODUCTION_READINESS_GAP_ASSESSMENT.md) | Baseline gap assessment across K8s, LLM, and security pillars |
| [docs/KUBERNETES_PRODUCTION_ENGINEERING_REPORT.md](./docs/KUBERNETES_PRODUCTION_ENGINEERING_REPORT.md) | Stateful circuit architecture, PDBs, SA, and Prometheus alerts |
| [docs/LLM_INTELLIGENCE_ARCHITECTURE.md](./docs/LLM_INTELLIGENCE_ARCHITECTURE.md) | Out-of-band LLM observability copilot architecture |
| [docs/LLM_SECURITY_BOUNDARIES.md](./docs/LLM_SECURITY_BOUNDARIES.md) | Threat model and 10 non-negotiable AI security boundaries |
| [docs/PRODUCTION_ENGINEERING_FINAL_REPORT.md](./docs/PRODUCTION_ENGINEERING_FINAL_REPORT.md) | Master production engineering closeout report |
| [docs/PHASE2_VALIDATION_CLOSEOUT_REPORT.md](./docs/PHASE2_VALIDATION_CLOSEOUT_REPORT.md) | Phase 2 production validation, supply-chain audit, and observability hardening |

### v1.0 RC Documents (this sprint)

| Document | Purpose |
|----------|---------|
| [docs/architecture/SYSTEM_ARCHITECTURE.md](./docs/architecture/SYSTEM_ARCHITECTURE.md) | Full architecture with Mermaid diagrams |
| [docs/architecture/PROTOCOL_SPECIFICATION.md](./docs/architecture/PROTOCOL_SPECIFICATION.md) | Wire protocol values from source code |
| [docs/architecture/THREAT_MODEL.md](./docs/architecture/THREAT_MODEL.md) | 10-threat matrix with status |
| [docs/architecture/SECURITY_ASSUMPTIONS.md](./docs/architecture/SECURITY_ASSUMPTIONS.md) | Security assumption inventory |
| [docs/V1_RELEASE_CHECKLIST.md](./docs/V1_RELEASE_CHECKLIST.md) | RC verification checklist |
| [docs/V1_RELEASE_CANDIDATE_REPORT.md](./docs/V1_RELEASE_CANDIDATE_REPORT.md) | Consolidated RC engineering report |
| [scripts/demo_v1.ps1](./scripts/demo_v1.ps1) | Automated end-to-end demo script |

### Protocol & Security

| Document | Purpose |
|----------|---------|
| [PROTOCOL_SPEC.md](./PROTOCOL_SPEC.md) | Wire framing, cell headers, Noise parameters |
| [SECURITY_DESIGN.md](./SECURITY_DESIGN.md) | Primitive selection, key derivation, rekeying |
| [THREAT_MODEL.md](./THREAT_MODEL.md) | 9 threat categories + verification tests |
| [SECURITY_REVIEW.md](./SECURITY_REVIEW.md) | Day-3 internal security review |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Trust boundaries, RAM state, Mermaid diagrams |

### Engineering Reports

| Document | Coverage |
|----------|---------|
| [docs/V03_INTEGRATED_SECURITY_ASSURANCE_REPORT.md](./docs/V03_INTEGRATED_SECURITY_ASSURANCE_REPORT.md) | v0.3 consolidated report |
| [docs/V03_ADVANCED_FUZZING_REPORT.md](./docs/V03_ADVANCED_FUZZING_REPORT.md) | 2 M+ fuzz executions |
| [docs/V03_EXTENDED_RELIABILITY_REPORT.md](./docs/V03_EXTENDED_RELIABILITY_REPORT.md) | 30-min soak test |
| [docs/V03_FAILURE_INJECTION_REPORT.md](./docs/V03_FAILURE_INJECTION_REPORT.md) | Docker + K8s failure injection |
| [docs/V03_SUPPLY_CHAIN_SECURITY_REPORT.md](./docs/V03_SUPPLY_CHAIN_SECURITY_REPORT.md) | 81 packages, SPDX audit |
| [docs/V03_CRYPTO_KEY_LIFECYCLE_REPORT.md](./docs/V03_CRYPTO_KEY_LIFECYCLE_REPORT.md) | ZeroizingCryptoResolver |
| [docs/V03_MULTIREPLICA_SECURITY_REVIEW.md](./docs/V03_MULTIREPLICA_SECURITY_REVIEW.md) | Multi-replica threat analysis |
| [docs/DAY_8_10_INTEGRATED_REPORT.md](./docs/DAY_8_10_INTEGRATED_REPORT.md) | Days 8–10 K8s + observability |

---

## Security Disclaimer

> [!CAUTION]
> **RESEARCH PROTOTYPE — NOT PRODUCTION READY**
>
> This system is an engineering research prototype. It:
>
> - Has **not** been externally audited by a qualified cryptographer or security researcher
> - Does **not** defeat global traffic correlation attacks
> - Does **not** provide anonymity guarantees against a global passive adversary
> - Does **not** protect against colluding relay operators
> - Has **not** been reviewed for production deployment
>
> Do not use this system for real privacy-sensitive communications.  
> Do not expose relay services on public networks.  
> Do not use this system to circumvent legal access controls.
>
> All security properties stated in this documentation are design goals verified in a research context. They are classified as `VERIFIED OFFLINE`, `VERIFIED`, `NOT VERIFIED`, or `BLOCKED` — never as production guarantees.

---

*VEXREACH Private Relay v1.0 Release Candidate | Branch: `master` | Commit: `4481205`*
