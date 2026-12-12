"""Evidence integrity: canonical manifests, DSSE/Ed25519 signing and trust-store verification."""

from packages.core.evidence.git_provenance import GitState, detect_git_state
from packages.core.evidence.manifest import (
    ENVELOPE_FILENAME,
    MANIFEST_VERSION,
    CanonicalizationError,
    build_evidence_manifest,
    canonical_json_bytes,
    parse_canonical_json,
)
from packages.core.evidence.signing import (
    PAYLOAD_TYPE,
    SigningError,
    TrustStore,
    VerificationResult,
    VerificationStatus,
    generate_signing_key,
    load_private_key,
    sign_manifest,
    verify_envelope,
    verify_evidence_directory,
    write_envelope,
)

__all__ = [
    "ENVELOPE_FILENAME",
    "MANIFEST_VERSION",
    "PAYLOAD_TYPE",
    "CanonicalizationError",
    "GitState",
    "SigningError",
    "TrustStore",
    "VerificationResult",
    "VerificationStatus",
    "build_evidence_manifest",
    "canonical_json_bytes",
    "detect_git_state",
    "generate_signing_key",
    "load_private_key",
    "parse_canonical_json",
    "sign_manifest",
    "verify_envelope",
    "verify_evidence_directory",
    "write_envelope",
]
