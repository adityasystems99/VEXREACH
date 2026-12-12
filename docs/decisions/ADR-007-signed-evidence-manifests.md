# ADR-007: Signed evidence manifests (DSSE + Ed25519)

- Status: Accepted (2026-12-11)
- Supersedes: nothing. Extends ADR-003 (deterministic decisions) with evidence authenticity.

## Context

`EvidenceStore` records SHA-256 digests in `provenance.json`. Anyone who can write the evidence
directory can change an artifact and its digest together, so the digests show integrity against
accidents but not authenticity, origin, or the binding of evidence to a source commit and policy
version.

## Decision

1. **Manifest.** `packages/core/evidence/manifest.py` builds a versioned manifest
   (`schema = vexreach.evidence-manifest`, `manifest_version = 1`). It includes every file in the
   assessment directory (SHA-256 and size), well-known role digests (SBOM, advisory snapshot, call
   graph, reachability, runtime evidence, policy evaluation, OpenVEX), the Git commit and dirty
   state, tool versions, the policy id/version recorded by the policy evaluation, the OpenVEX
   document `@id`, and a random nonce.
2. **Canonical form.** Sorted keys, compact separators, UTF-8, no floats, no NaN, and duplicate
   keys rejected on parse. A verifier refuses a payload whose bytes are not already canonical.
3. **Envelope.** A DSSE v1 envelope (the in-toto attestation envelope), signed over
   `PAE(payloadType, payload)` with Ed25519 from `cryptography`. No custom primitives.
4. **Trust.** Verifiers supply a trust store (JSON) of public keys with status
   `active | retired | revoked`. Rotation: add the new key as `active` and mark the old key
   `retired`; earlier evidence still verifies. Compromise: mark the key `revoked`; every signature
   by it fails. Key ids are `sha256:` of the raw public key, and are re-derived on load.
5. **Verification order.** The signature is checked before the payload is parsed, then
   canonicality, manifest version, subject binding (expected assessment id / commit), required
   clean source, and finally missing, modified or unlisted artifacts.
6. **Git provenance.** The source tree is read with repository attributes, fsmonitor and hooks
   disabled, and system/global config ignored except the analyst's `core.autocrlf`/`core.eol`.
   Unknown state is recorded as `dirty: null`, never `false`.
7. **OpenVEX.** The OpenVEX 0.2.0 document is not modified (the schema has no evidence field).
   The manifest binds the document by digest and by `@id`.

## Consequences

- `vexreach evidence keygen|sign|verify` exits 0 only when the status is `verified`.
- Private keys never belong in Git: keygen refuses to write inside a work tree, never
  overwrites, can encrypt with `VEXREACH_SIGNING_KEY_PASSPHRASE`, and `*.key.pem` is ignored.
- **Not provided:** immutable storage, trusted timestamps (signing time is self-asserted),
  transparency-log inclusion, or protection if the signing key or the trust store is compromised.
  Dependency-source digests are only included when a `dependency-sources.json` artifact exists,
  which the analyzers do not produce yet.
