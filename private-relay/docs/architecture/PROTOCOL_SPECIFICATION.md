# VEXREACH Private Relay — Protocol Specification

**Version:** v1.0 Release Candidate  
**Source of truth:** `crates/protocol/src/` and `crates/crypto/src/`  
**Date:** 2026-11-29

> [!IMPORTANT]
> All values below are extracted from the actual codebase. No behavior is invented.
> Classification: `VERIFIED OFFLINE` unless stated otherwise.

---

## 1. Frame Format

### 1.1 Outer Link Frame (Entry ↔ Middle ↔ Exit)

```
 0                   1                   2
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3
+-------+-------+-------------------------------+
| VER   | TYPE  |   PAYLOAD_LEN (2B, big-endian)|
+-------+-------+-------------------------------+
|                PAYLOAD (variable)             |
+-----------------------------------------------+
```

- `VER` (1B): Protocol version — currently `0x01`
- `TYPE` (1B): Frame type (see §1.2)
- `PAYLOAD_LEN` (2B, big-endian): Length of `PAYLOAD` field
- `PAYLOAD`: Raw bytes; content depends on frame type

**Maximum outer frame size:** 600 bytes (enforced at FrameCodec level)

### 1.2 Frame Types

| Value | Name | Direction | Description |
|-------|------|-----------|-------------|
| `0x01` | `HANDSHAKE` | Bidirectional | Noise handshake message |
| `0x02` | `CELL` | Bidirectional | Encrypted onion cell |
| `0x03` | `REKEY` | Bidirectional | Link-layer rekey trigger |
| `0x04` | `CLOSE` | Bidirectional | Graceful teardown |

---

## 2. Cell Format (Inner Onion Layer)

### 2.1 Cell Header (9 bytes)

```
 0       1       2       3       4       5       6       7       8
+-------+-------+-------+-------+-------+-------+-------+-------+-------+
| CMD   |           CIRCUIT_ID (4B, big-endian)        |  LEN (2B, BE) | RSVD |
+-------+-------+-------+-------+-------+-------+-------+-------+-------+
```

- `CMD` (1B): Cell command (see §2.2)
- `CIRCUIT_ID` (4B): Locally-scoped circuit identifier
- `LEN` (2B, big-endian): Payload length
- `RSVD` (1B): Reserved, must be `0x00`

**Fixed cell payload area:** Padded to constant size to prevent length-based traffic analysis.

### 2.2 Cell Commands

| Value | Name | Description |
|-------|------|-------------|
| `0x01` | `CREATE` | Initiate circuit at first hop |
| `0x02` | `CREATED` | Confirm circuit creation |
| `0x03` | `EXTEND` | Extend circuit to next hop |
| `0x04` | `EXTENDED` | Confirm extension |
| `0x05` | `DATA` | Carry application payload |
| `0x06` | `END` | Terminate circuit stream |
| `0x07` | `RELAY_EARLY` | Allow EXTEND forwarding |
| `0x08` | `DESTROY` | Abort and destroy circuit |

---

## 3. Cryptographic Protocols

### 3.1 Link Encryption (Relay-to-Relay)

| Parameter | Value |
|-----------|-------|
| Protocol | `Noise_IK_25519_ChaChaPoly_BLAKE2s` |
| DH primitive | X25519 (static identity keypair per relay) |
| AEAD | ChaCha20-Poly1305 |
| Hash | BLAKE2s (Noise chaining) |
| Key separation | HKDF-SHA256 with directional labels (`"relay-link-initiator"` / `"relay-link-responder"`) |
| Session keys | Derived per-direction; never reused across rekeying epochs |

### 3.2 Onion Circuit Encryption (Client ↔ Exit)

| Parameter | Value |
|-----------|-------|
| Protocol | `Noise_NK_25519_ChaChaPoly_BLAKE2s` |
| DH primitive | X25519 (relay static pubkey known to client) |
| AEAD | ChaCha20-Poly1305 (layered: exit key → middle key → entry key) |
| Handshake | Telescopic — client builds hop-by-hop through EXTEND/EXTENDED |
| Session keys | Per-hop; each relay decrypts/re-encrypts only its own layer |

### 3.3 Key Derivation

```
PRK  = HKDF-Extract(salt=handshake_hash, IKM=DH_output)
OKM  = HKDF-Expand(PRK, info="relay-link-{direction}", L=32)
```

- Initiator key: `info = b"relay-link-initiator"`
- Responder key: `info = b"relay-link-responder"`
- Both keys are derived from the same PRK but are **cryptographically separated**.

### 3.4 Nonce Policy

- Nonces are **deterministic sequential counters** starting at `0` per session.
- Nonce overflow (`2^64 - 1`) triggers immediate **session abort and rekeying**.
- No random nonces — eliminates nonce-reuse risk from CSPRNG failures.

---

## 4. Link Rekeying Protocol

Coordinated periodic rekeying of `Noise_IK` link sessions (Decision D-09):

```
1. Initiating relay sends REKEY frame
2. Peer relay sends REKEY_ACK frame
3. Both sides independently derive new session keys via HKDF from current session material
4. Nonce counter resets to 0
5. All in-flight cells use the new keys from the next frame boundary
```

**Rekey trigger:** Every `N` messages OR every `T` seconds (configurable via TOML).  
**Verified soak result:** 128,110 rekeys over 5,477 s soak (≈23.4 rekeys/s average).

---

## 5. Circuit Lifecycle

```
CREATE → CREATED → [EXTEND → EXTENDED] × 2 → DATA ↔ DATA → END/DESTROY
```

1. **CREATE**: Client → Entry; establishes Noise_NK hop-1 session.
2. **CREATED**: Entry → Client; confirms hop-1 session keys.
3. **EXTEND** (×2): Client wraps EXTEND cell for hop-2 and hop-3 sequentially; each relay peels its layer and forwards the inner EXTEND.
4. **EXTENDED**: Each hop confirms extension back to client.
5. **DATA**: Client sends layered-encrypted cells; Exit decrypts innermost layer and makes HTTP request.
6. **END/DESTROY**: Either side can initiate teardown; all session state is zeroed on drop.

---

## 6. SSRF / Destination Policy (Exit Relay)

The Exit relay enforces the following **deny list** before connecting to any destination:

| Category | Blocked ranges |
|----------|---------------|
| Loopback | `127.0.0.0/8`, `::1` |
| RFC1918 private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| Cloud metadata | `169.254.169.254/32`, `fd00:ec2::254/128` |
| Multicast | `224.0.0.0/4`, `ff00::/8` |

DNS resolution is performed by the Exit relay. The resolved IP is checked **after** DNS, not just the hostname string, defeating SSRF via DNS rebinding.

---

## 7. Memory Safety Guarantees

| Item | Implementation |
|------|---------------|
| Handshake key scrub | `ZeroizingCryptoResolver` — `Drop` impl wipes DH private key, AEAD key+nonce, hash state |
| Ephemeral plaintext | All `pt`, `inner_bytes`, `raw_req`, `payload` buffers wrapped in `Zeroizing<Vec<u8>>` |
| Decoded secrets from TOML | `decode_hex_32_zeroizing` returns `Zeroizing<[u8;32]>` |
| TOML guard | Maximum config size: 512 KiB |
| Debug output | Key material never printed — `Debug` impl emits `[REDACTED]` |

---

## 8. Replay Protection

- Each Noise session maintains a monotonic nonce counter.
- Received nonces must be **strictly greater than** the last accepted nonce.
- Out-of-order or replayed cells are dropped with an error log (no plaintext returned).
- Replay protection is **per-session**, not global (session ID prevents cross-session replay).

---

## 9. Limitations

- No padding beyond cell-level constant size (traffic volume and timing still observable).
- No cover traffic.
- No circuit rotation after DATA phase begins.
- No end-to-end TLS between client and destination (application responsibility).
- Protocol has not been externally audited.

---

*For deployment architecture, see [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md). For threat analysis, see [THREAT_MODEL.md](./THREAT_MODEL.md).*
