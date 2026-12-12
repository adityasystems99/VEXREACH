"""Versioned, canonically serialized evidence manifests binding every assessment artifact digest.

Canonical form (``canonical_json_bytes``): UTF-8 JSON with lexicographically sorted object keys,
no insignificant whitespace, no NaN/Infinity, and no floating-point numbers at all (floats have
several valid textual forms across serializers; manifests use integers and strings only). This
is the subset of RFC 8785 (JCS) whose output is identical across conforming implementations.
"""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.core import __version__ as vexreach_version
from packages.core.evidence.git_provenance import GitState, detect_git_state
from packages.core.utils.safe_path import calculate_file_sha256

MANIFEST_SCHEMA = "vexreach.evidence-manifest"
MANIFEST_VERSION = 1
SUPPORTED_MANIFEST_VERSIONS = frozenset({1})
ENVELOPE_FILENAME = "evidence-manifest.dsse.json"

MAX_ARTIFACTS = 10_000

# Well-known artifact roles -> file names written by EvidenceStore.
ARTIFACT_ROLES: dict[str, str] = {
    "sbom": "sbom-cyclonedx.json",
    "scanner_raw": "raw-trivy-vuln.json",
    "advisory_snapshot": "raw-osv-responses.json",
    "assessment": "discovery-assessment.json",
    "provenance": "provenance.json",
    "reachability": "reachability-analysis.json",
    "call_graph": "call-graph.json",
    "candidate_symbols": "candidate-symbols.json",
    "dependency_sources": "dependency-sources.json",
    "ai_intelligence": "ai-intelligence.json",
    "patch_evidence": "raw-patch-evidence.json",
    "attack_paths": "attack-paths.json",
    "runtime_evidence": "runtime-evidence.json",
    "risk": "risk-assessment.json",
    "policy_evaluation": "policy-evaluation.json",
    "openvex": "openvex.vex.json",
}


class CanonicalizationError(ValueError):
    """Raised when a value cannot be serialized in the deterministic canonical form."""


def _check_canonicalizable(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise CanonicalizationError(f"floating-point value not allowed at {path}")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_canonicalizable(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError(f"non-string key at {path}")
            _check_canonicalizable(v, f"{path}.{k}")
        return
    raise CanonicalizationError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize ``value`` to its unique canonical byte representation."""
    _check_canonicalizable(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise CanonicalizationError(f"duplicate key '{k}'")
        out[k] = v
    return out


def parse_canonical_json(data: bytes) -> Any:
    """Parse bytes and require that they are already in canonical form (no alternate encodings)."""
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CanonicalizationError(f"invalid JSON: {exc}") from exc
    if canonical_json_bytes(value) != data:
        raise CanonicalizationError("payload is not in canonical form")
    return value


def hash_artifacts(
    directory: Path, *, exclude: frozenset[str] = frozenset()
) -> dict[str, dict[str, Any]]:
    """SHA-256 and size of every regular file below ``directory`` (POSIX relative paths).

    Symbolic links are rejected: a link could make the manifest attest to content outside the
    evidence directory.
    """
    root = directory.resolve()
    result: dict[str, dict[str, Any]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if rel in exclude:
            continue
        if p.is_symlink():
            raise ValueError(f"symbolic link not allowed in evidence directory: {rel}")
        if not p.is_file():
            continue
        if len(result) >= MAX_ARTIFACTS:
            raise ValueError(f"evidence directory exceeds {MAX_ARTIFACTS} files")
        result[rel] = {"sha256": calculate_file_sha256(p), "size": p.stat().st_size}
    return result


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def build_evidence_manifest(
    assessment_dir: Path,
    *,
    assessment_id: str | None = None,
    source_path: Path | str | None = None,
    git_state: GitState | None = None,
    created_at: datetime | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Build a version-1 evidence manifest describing every file in ``assessment_dir``."""
    assessment_dir = Path(assessment_dir)
    if not assessment_dir.is_dir():
        raise FileNotFoundError(f"evidence directory not found: {assessment_dir}")
    artifacts = hash_artifacts(assessment_dir, exclude=frozenset({ENVELOPE_FILENAME}))
    if not artifacts:
        raise ValueError("evidence directory contains no artifacts")

    provenance = _read_json(assessment_dir / "provenance.json") or {}
    vex = _read_json(assessment_dir / "openvex.vex.json") or {}
    policy_eval = _read_json(assessment_dir / "policy-evaluation.json") or {}

    resolved_id = (
        assessment_id or _str_or_none(provenance.get("assessment_id")) or assessment_dir.name
    )
    src = source_path or _str_or_none(provenance.get("target_path"))
    if git_state is None:
        git_state = (
            detect_git_state(src) if src else GitState(None, None, "error", "no source path")
        )

    def digest(role: str) -> str | None:
        entry = artifacts.get(ARTIFACT_ROLES[role])
        return entry["sha256"] if entry else None

    when = (created_at or datetime.now(UTC)).astimezone(UTC)
    return {
        "schema": MANIFEST_SCHEMA,
        "manifest_version": MANIFEST_VERSION,
        "assessment_id": resolved_id,
        "created_at": when.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "nonce": nonce or secrets.token_hex(16),
        "subject": {
            "target_id": _str_or_none(provenance.get("target_id")),
            "source_snapshot_sha256": _str_or_none(provenance.get("source_snapshot_hash")),
            "git": git_state.to_dict(),
            "openvex_document_id": _str_or_none(vex.get("@id")),
        },
        "tools": {
            "vexreach": vexreach_version,
            "scanner": _str_or_none(provenance.get("scanner_name")),
            "scanner_version": _str_or_none(provenance.get("scanner_version")),
            "reachability_analyzer": _str_or_none(provenance.get("reachability_analyzer")),
            "ai_provider": _str_or_none(provenance.get("ai_intelligence_provider")),
        },
        # Only what the recorded policy evaluation states; never inferred from the running code.
        "policy": {
            "id": _str_or_none(policy_eval.get("policy_id")),
            "version": _str_or_none(policy_eval.get("policy_version")),
        },
        "advisory_snapshot": {
            "source": "osv" if digest("advisory_snapshot") else None,
            "sha256": digest("advisory_snapshot"),
            "retrieved_at": _str_or_none(provenance.get("intelligence_retrieved_at")),
        },
        "digests": {role: digest(role) for role in sorted(ARTIFACT_ROLES)},
        "artifacts": artifacts,
    }
