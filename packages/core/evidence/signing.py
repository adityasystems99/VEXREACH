"""DSSE-signed evidence envelopes (Ed25519 via ``cryptography``) and trust-store verification.

Envelope format: DSSE v1 (https://github.com/secure-systems-lab/dsse), the envelope used by
in-toto attestations. The signature covers ``PAE(payloadType, payload)``; the payload is the
canonical manifest bytes from :mod:`packages.core.evidence.manifest`.

What a VERIFIED result means: the manifest was signed by a key in the caller-supplied trust
store that is not revoked, and every file in the evidence directory currently matches the signed
digests. It does NOT make storage immutable, does not prove when signing happened (no trusted
timestamp), and is only as strong as the protection of the private key and of the trust store.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from packages.core.evidence.manifest import (
    ENVELOPE_FILENAME,
    MANIFEST_SCHEMA,
    SUPPORTED_MANIFEST_VERSIONS,
    CanonicalizationError,
    canonical_json_bytes,
    hash_artifacts,
    parse_canonical_json,
)

PAYLOAD_TYPE = "application/vnd.vexreach.evidence-manifest.v1+json"
TRUST_STORE_VERSION = 1
PASSPHRASE_ENV = "VEXREACH_SIGNING_KEY_PASSPHRASE"  # noqa: S105 - variable name, not a secret
MAX_ENVELOPE_BYTES = 8 * 1024 * 1024

KeyStatus = Literal["active", "retired", "revoked"]


class VerificationStatus(StrEnum):
    VERIFIED = "verified"
    MALFORMED_ENVELOPE = "malformed_envelope"
    UNSUPPORTED_PAYLOAD_TYPE = "unsupported_payload_type"
    UNTRUSTED_KEY = "untrusted_key"
    REVOKED_KEY = "revoked_key"
    INVALID_SIGNATURE = "invalid_signature"
    NON_CANONICAL_PAYLOAD = "non_canonical_payload"
    UNSUPPORTED_MANIFEST_VERSION = "unsupported_manifest_version"
    SUBJECT_MISMATCH = "subject_mismatch"
    DIRTY_SOURCE = "dirty_source"
    ARTIFACT_MISSING = "artifact_missing"
    ARTIFACT_MODIFIED = "artifact_modified"
    UNEXPECTED_ARTIFACT = "unexpected_artifact"
    ENVELOPE_MISSING = "envelope_missing"


@dataclass
class VerificationResult:
    status: VerificationStatus
    keyid: str | None = None
    manifest: dict[str, Any] | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.status is VerificationStatus.VERIFIED

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "verified": self.verified,
            "keyid": self.keyid,
            "assessment_id": (self.manifest or {}).get("assessment_id"),
            "problems": self.problems,
        }


class SigningError(RuntimeError):
    """Raised when evidence cannot be signed (missing key, unsafe key location, ...)."""


# --------------------------------------------------------------------------- DSSE helpers
def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 Pre-Authentication Encoding."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def public_key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _b64d(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("expected base64 string")
    return base64.b64decode(value.encode("ascii"), validate=True)


# --------------------------------------------------------------------------- keys
def _inside_git_worktree(path: Path) -> bool:
    for parent in [path, *path.parents]:
        if (parent / ".git").exists():
            return True
    return False


def generate_signing_key(
    out_dir: Path, *, name: str = "vexreach-evidence", allow_inside_git: bool = False
) -> tuple[Path, Path, str]:
    """Create an Ed25519 key pair. Returns (private_key_path, public_key_path, keyid).

    The private key is written with mode 0600, never overwrites an existing file, is encrypted
    when ``VEXREACH_SIGNING_KEY_PASSPHRASE`` is set, and is refused inside a Git working tree
    (to keep it out of commits) unless ``allow_inside_git`` is given.
    """
    out_dir = Path(out_dir).resolve()
    if _inside_git_worktree(out_dir) and not allow_inside_git:
        raise SigningError(
            f"refusing to write a private key inside a Git working tree ({out_dir}); "
            "choose a directory outside the repository"
        )
    out_dir.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    passphrase = os.environ.get(PASSPHRASE_ENV)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
        if passphrase
        else serialization.NoEncryption()
    )
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_path = out_dir / f"{name}.key.pem"
    pub_path = out_dir / f"{name}.pub.pem"
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv_pem)
    fd = os.open(pub_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pub_pem)
    return priv_path, pub_path, public_key_id(key.public_key())


def load_private_key(path: Path) -> Ed25519PrivateKey:
    passphrase = os.environ.get(PASSPHRASE_ENV)
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(), password=passphrase.encode("utf-8") if passphrase else None
        )
    except (ValueError, TypeError) as exc:
        raise SigningError(f"cannot load private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("signing key must be Ed25519")
    return key


def load_public_key_pem(pem: str | bytes) -> Ed25519PublicKey:
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("trusted key must be Ed25519")
    return key


# --------------------------------------------------------------------------- trust store
@dataclass(frozen=True)
class TrustedKey:
    keyid: str
    public_key: Ed25519PublicKey
    status: KeyStatus
    comment: str = ""


class TrustStore:
    """Verifier-side list of accepted public keys with rotation states.

    * ``active``  - current signing key; signatures accepted.
    * ``retired`` - rotated out; signatures made earlier are still accepted.
    * ``revoked`` - compromised or withdrawn; any signature by it fails verification.
    """

    def __init__(self, keys: list[TrustedKey]) -> None:
        self._keys = {k.keyid: k for k in keys}

    def get(self, keyid: str) -> TrustedKey | None:
        return self._keys.get(keyid)

    @classmethod
    def load(cls, path: Path) -> TrustStore:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != TRUST_STORE_VERSION:
            raise ValueError("unsupported trust store version")
        keys: list[TrustedKey] = []
        for entry in data.get("keys", []):
            pub = load_public_key_pem(entry["public_key_pem"])
            keyid = public_key_id(pub)
            if entry.get("keyid") not in (None, keyid):
                raise ValueError(
                    f"trust store keyid does not match its public key: {entry.get('keyid')}"
                )
            status = entry.get("status", "active")
            if status not in ("active", "retired", "revoked"):
                raise ValueError(f"invalid key status: {status}")
            keys.append(TrustedKey(keyid, pub, status, str(entry.get("comment", ""))))
        return cls(keys)

    @staticmethod
    def entry_for(
        public_key_pem: str, *, status: KeyStatus = "active", comment: str = ""
    ) -> dict[str, Any]:
        pub = load_public_key_pem(public_key_pem)
        return {
            "keyid": public_key_id(pub),
            "public_key_pem": public_key_pem,
            "status": status,
            "comment": comment,
        }


# --------------------------------------------------------------------------- sign / verify
def sign_manifest(manifest: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    payload = canonical_json_bytes(manifest)
    sig = private_key.sign(pae(PAYLOAD_TYPE, payload))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": public_key_id(private_key.public_key()),
                "sig": base64.b64encode(sig).decode("ascii"),
            }
        ],
    }


def write_envelope(assessment_dir: Path, envelope: dict[str, Any]) -> Path:
    path = Path(assessment_dir) / ENVELOPE_FILENAME
    path.write_text(json.dumps(envelope, indent=2, sort_keys=True), encoding="utf-8")
    return path


def verify_envelope(
    envelope: Any,
    trust_store: TrustStore,
    *,
    evidence_dir: Path | None = None,
    expected_assessment_id: str | None = None,
    expected_commit: str | None = None,
    require_clean_source: bool = False,
    allow_unlisted_files: bool = False,
) -> VerificationResult:
    """Verify signature first, then manifest semantics, then (optionally) artifact digests."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("signatures"), list):
        return VerificationResult(
            VerificationStatus.MALFORMED_ENVELOPE, problems=["envelope structure"]
        )
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return VerificationResult(
            VerificationStatus.UNSUPPORTED_PAYLOAD_TYPE,
            problems=[str(envelope.get("payloadType"))[:100]],
        )
    try:
        payload = _b64d(envelope.get("payload"))
    except (ValueError, binascii.Error):
        return VerificationResult(
            VerificationStatus.MALFORMED_ENVELOPE, problems=["payload encoding"]
        )

    message = pae(PAYLOAD_TYPE, payload)
    accepted_keyid: str | None = None
    saw_untrusted = saw_invalid = False
    for sig_entry in envelope["signatures"]:
        if not isinstance(sig_entry, dict):
            return VerificationResult(
                VerificationStatus.MALFORMED_ENVELOPE, problems=["signature entry"]
            )
        keyid = sig_entry.get("keyid")
        trusted = trust_store.get(keyid) if isinstance(keyid, str) else None
        if trusted is None:
            saw_untrusted = True
            continue
        try:
            trusted.public_key.verify(_b64d(sig_entry.get("sig")), message)
        except (InvalidSignature, ValueError, binascii.Error):
            saw_invalid = True
            continue
        if trusted.status == "revoked":
            # A valid signature from a revoked key is an explicit failure, not "try the next one".
            return VerificationResult(
                VerificationStatus.REVOKED_KEY, keyid=keyid, problems=[f"key {keyid} is revoked"]
            )
        accepted_keyid = accepted_keyid or keyid
    if accepted_keyid is None:
        if saw_invalid:
            return VerificationResult(
                VerificationStatus.INVALID_SIGNATURE, problems=["signature does not verify"]
            )
        return VerificationResult(
            VerificationStatus.UNTRUSTED_KEY,
            problems=["no signature from a trusted key" if saw_untrusted else "no signatures"],
        )

    try:
        manifest = parse_canonical_json(payload)
    except CanonicalizationError as exc:
        return VerificationResult(
            VerificationStatus.NON_CANONICAL_PAYLOAD, accepted_keyid, problems=[str(exc)]
        )
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != MANIFEST_SCHEMA
        or manifest.get("manifest_version") not in SUPPORTED_MANIFEST_VERSIONS
    ):
        version = manifest.get("manifest_version") if isinstance(manifest, dict) else None
        return VerificationResult(
            VerificationStatus.UNSUPPORTED_MANIFEST_VERSION,
            accepted_keyid,
            problems=[f"manifest_version={version!r}"],
        )

    result = VerificationResult(VerificationStatus.VERIFIED, accepted_keyid, manifest)
    subject_git = (manifest.get("subject") or {}).get("git") or {}
    if (
        expected_assessment_id is not None
        and manifest.get("assessment_id") != expected_assessment_id
    ):
        result.status = VerificationStatus.SUBJECT_MISMATCH
        result.problems.append("assessment_id does not match the expected assessment")
        return result
    if expected_commit is not None and subject_git.get("commit") != expected_commit:
        result.status = VerificationStatus.SUBJECT_MISMATCH
        result.problems.append("source commit does not match the expected commit")
        return result
    if require_clean_source and subject_git.get("dirty") is not False:
        result.status = VerificationStatus.DIRTY_SOURCE
        result.problems.append(
            "source working tree was dirty"
            if subject_git.get("dirty")
            else "source cleanliness unknown"
        )
        return result

    if evidence_dir is not None:
        signed = manifest.get("artifacts")
        if not isinstance(signed, dict) or not signed:
            result.status = VerificationStatus.MALFORMED_ENVELOPE
            result.problems.append("manifest has no artifacts")
            return result
        try:
            current = hash_artifacts(Path(evidence_dir), exclude=frozenset({ENVELOPE_FILENAME}))
        except (ValueError, OSError) as exc:
            result.status = VerificationStatus.ARTIFACT_MODIFIED
            result.problems.append(str(exc))
            return result
        missing = sorted(set(signed) - set(current))
        modified = sorted(
            name
            for name in set(signed) & set(current)
            if not isinstance(signed[name], dict)
            or signed[name].get("sha256") != current[name]["sha256"]
        )
        extra = sorted(set(current) - set(signed))
        if missing:
            result.status = VerificationStatus.ARTIFACT_MISSING
            result.problems.extend(f"missing: {n}" for n in missing)
        elif modified:
            result.status = VerificationStatus.ARTIFACT_MODIFIED
            result.problems.extend(f"modified: {n}" for n in modified)
        elif extra and not allow_unlisted_files:
            result.status = VerificationStatus.UNEXPECTED_ARTIFACT
            result.problems.extend(f"not covered by signature: {n}" for n in extra)
    return result


def verify_evidence_directory(
    evidence_dir: Path, trust_store: TrustStore, **kwargs: Any
) -> VerificationResult:
    path = Path(evidence_dir) / ENVELOPE_FILENAME
    if not path.is_file():
        return VerificationResult(
            VerificationStatus.ENVELOPE_MISSING, problems=[f"{ENVELOPE_FILENAME} not found"]
        )
    if path.stat().st_size > MAX_ENVELOPE_BYTES:
        return VerificationResult(
            VerificationStatus.MALFORMED_ENVELOPE, problems=["envelope too large"]
        )
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return VerificationResult(
            VerificationStatus.MALFORMED_ENVELOPE, problems=["envelope is not JSON"]
        )
    return verify_envelope(envelope, trust_store, evidence_dir=evidence_dir, **kwargs)
