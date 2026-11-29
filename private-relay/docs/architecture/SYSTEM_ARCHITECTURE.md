# VEXREACH Private Relay — System Architecture

**Version:** v1.0 Release Candidate  
**Branch:** `master` | **Commit:** `0021931`  
**Date:** 2026-11-29  
**Status:** Research Prototype — Not Production Ready

---

## 1. Overview

Private Relay is a 3-hop, privacy-preserving relay overlay written entirely in Rust. It routes traffic along a fixed path:

```
Client → Entry Relay → Middle Relay → Exit Relay → Destination
```

Each hop performs a **Noise Protocol** handshake (`Noise_NK` for onion circuits, `Noise_IK` for persistent link sessions) and applies a layer of **ChaCha20-Poly1305** authenticated encryption. No single relay node has access to both the sender identity and the final destination simultaneously.

---

## 2. High-Level Architecture

```mermaid
flowchart LR
    C["Client\n(relay-client)"]
    E["Entry Relay\n(relay-entry\nport 9101)"]
    M["Middle Relay\n(relay-middle\nport 9102)"]
    X["Exit Relay\n(relay-exit\nport 9103)"]
    D["Destination\n(HTTP server)"]

    C -->|"Noise_NK circuit\nChaCha20-Poly1305\nlayer-3 (exit key)"| E
    E -->|"Noise_IK link\nChaCha20-Poly1305\nlayer-2 (middle key)"| M
    M -->|"Noise_IK link\nChaCha20-Poly1305\nlayer-1 (exit key)"| X
    X -->|"Plaintext HTTP\n(within trusted network)"| D
```

---

## 3. Component Inventory

| Binary | Crate | Role | Listen Port |
|--------|-------|------|-------------|
| `relay-entry` | `crates/relay` | Receives client connections, outer Noise_NK handshake, circuit management | `9101` |
| `relay-middle` | `crates/relay` | Hop forwarding, link re-encryption | `9102` |
| `relay-exit` | `crates/relay` | Inner decryption, SSRF enforcement, outbound HTTP | `9103` |
| `relay-client` | `crates/client` | Builds telescopic Noise_NK circuit, sends/receives cells | — |
| `demo-dest` | `crates/cli` | Minimal HTTP echo destination for testing | `9200` |
| `relay-keygen` | `crates/cli` | X25519 keypair generation with `--split-dirs` | — |

---

## 4. Crate Dependency Graph

```mermaid
flowchart TD
    relay["crates/relay\n(relay-entry/middle/exit)"]
    client["crates/client\n(relay-client)"]
    cli["crates/cli\n(relay-keygen, demo-dest, examples)"]
    network["crates/network\n(TcpTransport, FrameCodec)"]
    crypto["crates/crypto\n(HopSession, LinkSession, ZeroizingCryptoResolver)"]
    protocol["crates/protocol\n(Cell encoding/decoding, 600B frames)"]

    relay --> network
    relay --> crypto
    relay --> protocol
    client --> crypto
    client --> protocol
    client --> network
    cli --> relay
    cli --> client
    crypto --> protocol
```

---

## 5. Data Flow

### 5.1 Circuit Build (Telescopic Noise_NK)

```mermaid
sequenceDiagram
    participant C as Client
    participant E as Entry
    participant M as Middle
    participant X as Exit

    C->>E: Noise_NK Handshake (hop 1, Entry pubkey)
    E-->>C: Noise_NK Response
    Note over C,E: Hop-1 transport established

    C->>E: EXTEND cell (encrypted, hop-1 key)
    E->>M: Noise_NK Handshake (hop 2, Middle pubkey)
    M-->>E: Noise_NK Response
    E-->>C: EXTENDED cell

    C->>E: EXTEND cell (encrypted, hop-2 key)
    E->>M: Forward inner EXTEND
    M->>X: Noise_NK Handshake (hop 3, Exit pubkey)
    X-->>M: Noise_NK Response
    M-->>E: EXTENDED cell
    E-->>C: EXTENDED cell

    Note over C,X: 3-hop circuit established
```

### 5.2 Request Flow (Layered Decryption)

```mermaid
sequenceDiagram
    participant C as Client
    participant E as Entry
    participant M as Middle
    participant X as Exit
    participant D as Destination

    C->>E: Encrypted cell (3 layers: exit/middle/entry)
    E->>E: Decrypt outer layer (Noise_IK link key)
    E->>M: Forward cell (2 layers remaining)
    M->>M: Decrypt middle layer
    M->>X: Forward cell (1 layer remaining)
    X->>X: Decrypt inner layer (exit key)
    X->>D: Plaintext HTTP request
    D-->>X: HTTP response
    X->>M: Re-encrypt response
    M->>E: Re-encrypt
    E->>C: Fully re-encrypted response
```

---

## 6. Trust Boundaries

| Boundary | Trust Level | Notes |
|----------|-------------|-------|
| Client ↔ Entry | **Untrusted** | Noise_NK handshake; Entry learns client TCP source, not destination |
| Entry ↔ Middle | **Relay-to-Relay** | Noise_IK persistent link session; Middle sees neither client nor destination |
| Middle ↔ Exit | **Relay-to-Relay** | Noise_IK persistent link session; Exit sees destination, not client |
| Exit ↔ Destination | **Semi-trusted network** | SSRF guard; RFC1918/loopback/metadata IPs blocked |

---

## 7. Memory State Model

Each relay holds **strictly local in-memory state**:

| Relay | Local State | Lifetime |
|-------|-------------|----------|
| Entry | `CircuitTable` (circuit_id → hop-1 session), `LinkTable` (Entry→Middle link) | Per-connection |
| Middle | `ForwardTable` (circuit_id → hop-2 session), `LinkTable` (Middle→Exit link) | Per-connection |
| Exit | `InnerSession` (hop-3 session), SSRF allow-list | Per-connection |

No state is shared across replicas. This prevents horizontal scaling without a shared-state protocol (not in scope for v1.0).

---

## 8. Concurrency Model

- Async runtime: **Tokio** (multi-threaded)
- Each accepted TCP connection spawns a Tokio task
- Backpressure enforced via `MAX_CIRCUITS` limit (compile-time constant)
- Graceful shutdown via `tokio::signal::ctrl_c()` and `SIGTERM` handler
- No unsafe Rust in business logic crates

---

## 9. Infrastructure

### Docker Compose (5-container topology)

```
demo-dest:9200 ← relay-exit:9103 ← relay-middle:9102 ← relay-entry:9101 ← relay-client
```

All containers share a private Docker bridge network. No ports exposed to host except `relay-entry:9101` for client connections.

### Kubernetes (kind cluster, Kustomize)

- Namespace: `private-relay`
- Each relay role: `Deployment` with `replicas: 1`, `Recreate` strategy
- Calico `NetworkPolicy` enforces directed traffic (no cross-hop bypass)
- Prometheus scrape via `observability-prometheus.yaml`; Grafana dashboards via `observability-grafana.yaml`
- Secrets mounted as projected volumes (`secrets.example.yaml`)

---

## 10. Observability

| Signal | Implementation | Privacy |
|--------|---------------|---------|
| Prometheus metrics | Custom exporter, 9 gauges/counters | Zero PII — no IPs, URLs, or keys logged |
| Grafana dashboard | 10 panels (request rate, latency p50/p95/p99, rekey rate, error rate, circuit count, memory) | Aggregated only |
| Structured logs | `tracing` crate, `info`/`warn`/`error` levels | IP/URL/key fields replaced with `[REDACTED]` |

---

## 11. Known Architectural Limitations (v1.0 RC)

1. **No traffic correlation resistance** — timing, volume, and packet-size patterns are not obfuscated.
2. **Static 3-hop topology** — no dynamic path selection or guard nodes.
3. **No multi-replica state sharing** — circuit state is local to each Pod.
4. **No external audit** — cryptographic implementation has not been reviewed by a third party.
5. **Exit→Destination is plaintext HTTP** — TLS termination at the destination is the application's responsibility.

---

*This document describes the v1.0 RC architecture. For the protocol wire format, see [PROTOCOL_SPECIFICATION.md](./PROTOCOL_SPECIFICATION.md). For threat analysis, see [THREAT_MODEL.md](./THREAT_MODEL.md).*
