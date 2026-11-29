# VEXREACH Private Relay — Threat Model

**Version:** v1.0 Release Candidate  
**Date:** 2026-11-29  
**Classification:** Research Prototype — Not Production Ready

> [!WARNING]
> This threat model covers the design intent of v1.0 RC. It does not constitute a professional security audit. External review is recommended before any deployment beyond a development sandbox.

---

## 1. System Assets

| Asset | Description | Sensitivity |
|-------|-------------|-------------|
| Client identity (IP address) | TCP source of the connecting client | HIGH |
| Destination address | The HTTP target the client is reaching | HIGH |
| Request/response payload | Application-layer data traversing the relay | HIGH |
| Session keys (Noise handshake material) | Per-session ephemeral AEAD keys | CRITICAL |
| Relay static identity keys (X25519) | Long-lived private keys pinned per relay node | CRITICAL |
| Circuit routing state | In-memory mapping of circuit IDs to sessions | HIGH |
| Prometheus metrics | Aggregated counters — no PII | LOW |

---

## 2. Trust Boundaries

| Boundary | Trust Level |
|----------|-------------|
| Client ↔ Entry relay | Untrusted — client is anonymous |
| Entry ↔ Middle relay | Relay-controlled network — authenticated via Noise_IK |
| Middle ↔ Exit relay | Relay-controlled network — authenticated via Noise_IK |
| Exit ↔ Destination | Semi-trusted — SSRF controls enforced |
| Relay container ↔ Host OS | Docker bridge network — isolated per Compose/K8s NetworkPolicy |

---

## 3. Threat Matrix

### T-01: Client Deanonymization by Colluding Relays

| Attribute | Detail |
|-----------|--------|
| **Threat** | An attacker controls two or more relay nodes and correlates traffic to link client identity to destination |
| **Attack** | Timing, volume, and packet-size correlation between Entry and Exit |
| **Mitigation** | Fixed-size 600 B outer frames reduce size-based correlation at link layer |
| **Residual Risk** | **HIGH** — timing and volume correlation remain feasible for a global passive adversary or colluding relay pair |
| **Status** | ⚠️ **PARTIAL** — no cover traffic, no padding beyond cell level |

### T-02: Passive Traffic Analysis (Global Passive Adversary)

| Attribute | Detail |
|-----------|--------|
| **Threat** | Network observer monitors all relay links and correlates traffic flows |
| **Attack** | Statistical correlation of timing and volume between Entry input and Exit output |
| **Mitigation** | None — no mix network, no dummy traffic |
| **Residual Risk** | **CRITICAL** |
| **Status** | ❌ **UNMITIGATED** — explicitly out of scope for v1.0 |

### T-03: Protocol Downgrade / Cipher Negotiation Attack

| Attribute | Detail |
|-----------|--------|
| **Threat** | MITM forces a weaker cipher suite |
| **Attack** | Modify Noise handshake to negotiate weak parameters |
| **Mitigation** | Noise protocol spec pins `Noise_NK` and `Noise_IK` with fixed cipher suites; no negotiation |
| **Residual Risk** | **LOW** — cipher is not negotiated; mismatch aborts connection |
| **Status** | ✅ **MITIGATED** |

### T-04: Replay Attack

| Attribute | Detail |
|-----------|--------|
| **Threat** | Attacker replays captured cells to repeat requests or manipulate state |
| **Attack** | Inject previously captured AEAD-authenticated cell with old nonce |
| **Mitigation** | Monotonic nonce counter; nonces must be strictly increasing; replayed nonces are rejected |
| **Residual Risk** | **LOW** |
| **Status** | ✅ **MITIGATED** |

### T-05: Key Material Exposure via Memory Dump

| Attribute | Detail |
|-----------|--------|
| **Threat** | Attacker obtains process memory dump and extracts session keys |
| **Attack** | Core dump, `/proc/mem` read, container escape |
| **Mitigation** | `ZeroizingCryptoResolver` wipes DH keys, AEAD keys, and hash state on `Drop`; plaintext buffers use `Zeroizing<Vec<u8>>` |
| **Residual Risk** | **MEDIUM** — Rust does not guarantee compiler will not optimize away zeroing; `zeroize` crate uses volatile writes to resist this |
| **Status** | ✅ **MITIGATED** (best-effort — no hardware memory encryption) |

### T-06: SSRF via Exit Relay

| Attribute | Detail |
|-----------|--------|
| **Threat** | Attacker uses relay as a proxy to reach internal/cloud-metadata services |
| **Attack** | Send HTTP request to `169.254.169.254`, `10.x.x.x`, etc. |
| **Mitigation** | Exit relay enforces deny list (RFC1918, loopback, link-local, metadata IPs) **after DNS resolution** |
| **Residual Risk** | **LOW** — DNS rebinding mitigated by post-resolution check |
| **Status** | ✅ **MITIGATED** — verified by SSRF unit tests |

### T-07: Configuration Injection

| Attribute | Detail |
|-----------|--------|
| **Threat** | Attacker supplies a crafted TOML config to crash or extract keys |
| **Attack** | Oversized config, embedded key material, malformed TOML |
| **Mitigation** | 512 KiB TOML guard; `decode_hex_32_zeroizing` returns `Zeroizing` buffer; config parsed before any network binding |
| **Residual Risk** | **LOW** |
| **Status** | ✅ **MITIGATED** |

### T-08: Denial of Service (Circuit Exhaustion)

| Attribute | Detail |
|-----------|--------|
| **Threat** | Attacker floods relay with connection requests to exhaust circuit table |
| **Attack** | Open many TCP connections without completing handshake |
| **Mitigation** | `MAX_CIRCUITS` compile-time constant limits active circuits; handshake timeout enforced |
| **Residual Risk** | **MEDIUM** — no IP-based rate limiting in v1.0 |
| **Status** | ⚠️ **PARTIAL** |

### T-09: Sensitive Data in Logs / Metrics

| Attribute | Detail |
|-----------|--------|
| **Threat** | Logs or metrics expose client IPs, destinations, or key material |
| **Attack** | Read log files or Prometheus endpoint |
| **Mitigation** | All log fields with IP/URL/key data use `[REDACTED]`; Prometheus metrics export only counters/gauges with no PII |
| **Residual Risk** | **LOW** |
| **Status** | ✅ **MITIGATED** — verified by log-redaction tests |

### T-10: Container / K8s Privilege Escalation

| Attribute | Detail |
|-----------|--------|
| **Threat** | Compromised container escapes to host |
| **Attack** | Writable root filesystem, privileged container, hostPath mounts |
| **Mitigation** | `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `drop: ["ALL"]`, `runAsNonRoot: true` (UID 10001), `seccompProfile: RuntimeDefault`, no Docker socket access |
| **Residual Risk** | **LOW** in a patched container runtime |
| **Status** | ✅ **MITIGATED** |

---

## 4. Out-of-Scope Threats (v1.0 RC)

| Threat | Reason Deferred |
|--------|----------------|
| Global passive adversary (traffic correlation) | Requires mix network / cover traffic — out of v1.0 scope |
| Colluding relay operators | Requires trusted relay selection, reputation systems |
| Client-side anonymity (browser fingerprinting, JS) | Outside relay scope |
| Long-term key compromise (PFS limitation) | Noise_IK provides forward secrecy for session keys; static identity keys require rotation |
| External cryptographic audit | Requires third-party auditor engagement |

---

## 5. Residual Risk Summary

| Risk | Severity | Status |
|------|----------|--------|
| Traffic correlation (global adversary) | CRITICAL | UNMITIGATED |
| Colluding relay deanonymization | HIGH | PARTIAL |
| DoS / circuit exhaustion | MEDIUM | PARTIAL |
| Session key exposure in memory | MEDIUM | MITIGATED (best-effort) |
| All other threats | LOW | MITIGATED |

---

## 6. Security Assumptions

See [SECURITY_ASSUMPTIONS.md](./SECURITY_ASSUMPTIONS.md) for the full list of assumptions this threat model depends on.

---

*For the wire protocol, see [PROTOCOL_SPECIFICATION.md](./PROTOCOL_SPECIFICATION.md). For architecture, see [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md).*
