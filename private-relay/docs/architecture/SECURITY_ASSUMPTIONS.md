# VEXREACH Private Relay — Security Assumptions

**Version:** v1.0 Release Candidate  
**Date:** 2026-11-29

> [!NOTE]
> Security properties of Private Relay hold **only when** the following assumptions are satisfied. If any assumption is violated, the stated protections may not hold.

---

## 1. Network Assumptions

| ID | Assumption | If Violated |
|----|------------|-------------|
| **NA-01** | The attacker cannot observe all links simultaneously (global passive adversary model is out of scope) | Traffic correlation becomes straightforward |
| **NA-02** | The attacker cannot inject or modify TCP segments on relay-to-relay links | MITM relay link attacks become possible |
| **NA-03** | DNS resolution at the Exit relay is performed by a non-compromised resolver | DNS hijacking could bypass SSRF guards |
| **NA-04** | The relay-to-relay network is not controlled by a single attacker | Colluding middle-box could correlate all traffic |

---

## 2. Relay Operator Assumptions

| ID | Assumption | If Violated |
|----|------------|-------------|
| **RO-01** | At least one of the three relay operators is honest (non-colluding) | Full deanonymization is possible |
| **RO-02** | Relay operators do not retain traffic logs | Retrospective correlation becomes possible |
| **RO-03** | Relay static identity key (X25519 private key) is kept confidential by each operator | Past and future sessions can be decrypted |
| **RO-04** | Relay operators apply timely OS and runtime security patches | Container escapes, kernel exploits may expose key material |

---

## 3. Client Assumptions

| ID | Assumption | If Violated |
|----|------------|-------------|
| **CL-01** | The client's device is not compromised | Local keylogger or memory reader defeats all relay protections |
| **CL-02** | The client obtains authentic public keys for each relay (out-of-band key distribution) | Active MITM at the first hop can defeat Noise_NK |
| **CL-03** | The client does not leak identifying information in application-layer payloads | Destinations can correlate requests to client identity |

---

## 4. Cryptographic Assumptions

| ID | Assumption | If Violated |
|----|------------|-------------|
| **CR-01** | X25519 discrete-log problem is computationally hard | Handshake key exchange is broken |
| **CR-02** | ChaCha20-Poly1305 is semantically secure under the nonce policy used | Authenticated encryption is broken |
| **CR-03** | HKDF-SHA256 is a secure PRF | Key separation between sessions breaks |
| **CR-04** | BLAKE2s collision resistance holds | Noise chaining hash can be manipulated |
| **CR-05** | The `snow` crate correctly implements Noise Protocol Framework | Implementation bugs could break stated properties |
| **CR-06** | The `zeroize` crate successfully zeroes key material (volatile writes not optimized away) | Key material persists in memory after session ends |

---

## 5. Infrastructure Assumptions

| ID | Assumption | If Violated |
|----|------------|-------------|
| **IN-01** | The Docker/Kubernetes runtime is not compromised | Container escape could expose all process memory |
| **IN-02** | The host kernel enforces namespace and cgroup isolation | A pod escape exposes neighboring relay state |
| **IN-03** | Calico (or equivalent) NetworkPolicy is correctly enforced | Direct container-to-container bypass of the relay hop chain |
| **IN-04** | No secrets are mounted as environment variables or committed to the repository | Secrets can be read from process environment or git history |
| **IN-05** | Prometheus and Grafana endpoints are not exposed publicly | Metric scrapers observe aggregate traffic patterns |

---

## 6. What This System Does NOT Assume

- **It does NOT assume the destination is trustworthy.** The Exit relay enforces SSRF controls, but the destination can observe all application data.
- **It does NOT assume timing unobservability.** No cover traffic or dummy cells are generated.
- **It does NOT assume resistance to traffic volume correlation.** Fixed-size frames reduce size leakage but volume remains observable.
- **It does NOT assume the absence of a global network observer.**
- **It does NOT provide end-to-end TLS.** TLS between client and destination must be provided by the application layer.

---

## 7. External Audit Status

| Audit Type | Status |
|------------|--------|
| Internal code review (automated: `clippy`, `cargo-audit`) | ✅ VERIFIED OFFLINE |
| Fuzz testing (2,000,048 executions) | ✅ VERIFIED OFFLINE |
| External cryptographic audit by qualified third party | ❌ NOT PERFORMED |
| Formal verification of Noise handshake | ❌ NOT PERFORMED |

> [!CAUTION]
> This system has **not** been externally audited. The cryptographic assumptions above are based on public literature and the properties claimed by the referenced libraries. An independent audit is required before any real-world deployment.

---

*For the threat matrix, see [THREAT_MODEL.md](./THREAT_MODEL.md). For protocol values, see [PROTOCOL_SPECIFICATION.md](./PROTOCOL_SPECIFICATION.md).*
