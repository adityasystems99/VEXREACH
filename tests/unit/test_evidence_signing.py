"""Evidence manifest canonicalization, DSSE/Ed25519 signing, tamper and trust verification."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packages.core.evidence import (
    ENVELOPE_FILENAME,
    CanonicalizationError,
    GitState,
    SigningError,
    TrustStore,
    VerificationStatus,
    build_evidence_manifest,
    canonical_json_bytes,
    detect_git_state,
    generate_signing_key,
    parse_canonical_json,
    sign_manifest,
    verify_envelope,
    verify_evidence_directory,
    write_envelope,
)
from packages.core.evidence.signing import PAYLOAD_TYPE, TrustedKey, pae, public_key_id

CLEAN = GitState("a" * 40, False, "git")
FIXED_TIME = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)


def _evidence_dir(tmp_path: Path, name: str = "assess-1") -> Path:
    d = tmp_path / name
    d.mkdir()
    (d / "openvex.vex.json").write_text(
        json.dumps({"@id": "https://vexreach.org/vex/x", "statements": []})
    )
    (d / "policy-evaluation.json").write_text(
        json.dumps({"policy_id": "vexreach-openvex-policy", "policy_version": "2.0.0"})
    )
    (d / "raw-osv-responses.json").write_text("[]")
    (d / "provenance.json").write_text(
        json.dumps({"assessment_id": name, "target_id": "t1", "source_snapshot_hash": "b" * 64})
    )
    return d


def _store(*keys: tuple[Ed25519PrivateKey, str]) -> TrustStore:
    return TrustStore(
        [TrustedKey(public_key_id(k.public_key()), k.public_key(), status) for k, status in keys]  # type: ignore[arg-type]
    )


def _signed(tmp_path: Path, key: Ed25519PrivateKey, **kw) -> Path:
    d = _evidence_dir(tmp_path, **kw)
    manifest = build_evidence_manifest(d, git_state=CLEAN, created_at=FIXED_TIME, nonce="00" * 16)
    write_envelope(d, sign_manifest(manifest, key))
    return d


# ------------------------------------------------------------------ canonical serialization
def test_canonical_serialization_is_order_independent_and_stable():
    a = {"b": [1, {"y": "é", "x": None}], "a": True}
    b = {"a": True, "b": [1, {"x": None, "y": "é"}]}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert canonical_json_bytes(a) == '{"a":true,"b":[1,{"x":null,"y":"é"}]}'.encode()


@pytest.mark.parametrize("bad", [{"f": 1.5}, {"n": float("nan")}, {1: "x"}, {"s": {1, 2}}])
def test_canonical_serialization_rejects_ambiguous_values(bad):
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes(bad)


def test_parse_canonical_rejects_whitespace_and_duplicate_keys():
    assert parse_canonical_json(b'{"a":1}') == {"a": 1}
    with pytest.raises(CanonicalizationError):
        parse_canonical_json(b'{"a": 1}')
    with pytest.raises(CanonicalizationError):
        parse_canonical_json(b'{"a":1,"a":2}')


def test_manifest_is_deterministic_for_identical_inputs(tmp_path):
    d = _evidence_dir(tmp_path)
    m1 = build_evidence_manifest(d, git_state=CLEAN, created_at=FIXED_TIME, nonce="00" * 16)
    m2 = build_evidence_manifest(d, git_state=CLEAN, created_at=FIXED_TIME, nonce="00" * 16)
    assert canonical_json_bytes(m1) == canonical_json_bytes(m2)
    assert m1["manifest_version"] == 1
    assert m1["policy"] == {"id": "vexreach-openvex-policy", "version": "2.0.0"}
    assert m1["digests"]["openvex"] == m1["artifacts"]["openvex.vex.json"]["sha256"]
    assert m1["subject"]["openvex_document_id"] == "https://vexreach.org/vex/x"
    assert m1["subject"]["source_snapshot_sha256"] == "b" * 64
    assert m1["digests"]["dependency_sources"] is None  # not produced -> explicitly absent


def test_manifest_does_not_infer_policy_version(tmp_path):
    d = _evidence_dir(tmp_path)
    (d / "policy-evaluation.json").unlink()
    m = build_evidence_manifest(d, git_state=CLEAN, created_at=FIXED_TIME)
    assert m["policy"] == {"id": None, "version": None}


# ------------------------------------------------------------------ happy path + tampering
def test_signed_evidence_verifies(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    result = verify_evidence_directory(
        d,
        _store((key, "active")),
        expected_assessment_id="assess-1",
        expected_commit="a" * 40,
        require_clean_source=True,
    )
    assert result.status is VerificationStatus.VERIFIED, result.problems
    assert result.keyid == public_key_id(key.public_key())


def test_modified_artifact_is_detected(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    (d / "openvex.vex.json").write_text('{"statements":[{"status":"not_affected"}]}')
    r = verify_evidence_directory(d, _store((key, "active")))
    assert r.status is VerificationStatus.ARTIFACT_MODIFIED
    assert "modified: openvex.vex.json" in r.problems


def test_missing_artifact_is_detected(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    (d / "raw-osv-responses.json").unlink()
    assert (
        verify_evidence_directory(d, _store((key, "active"))).status
        is VerificationStatus.ARTIFACT_MISSING
    )


def test_added_unsigned_file_is_detected(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    (d / "extra.json").write_text("{}")
    store = _store((key, "active"))
    assert verify_evidence_directory(d, store).status is VerificationStatus.UNEXPECTED_ARTIFACT
    assert verify_evidence_directory(d, store, allow_unlisted_files=True).verified


def test_missing_envelope(tmp_path):
    d = _evidence_dir(tmp_path)
    key = Ed25519PrivateKey.generate()
    assert (
        verify_evidence_directory(d, _store((key, "active"))).status
        is VerificationStatus.ENVELOPE_MISSING
    )


# ------------------------------------------------------------------ signatures and keys
def test_wrong_public_key_is_untrusted(tmp_path):
    signer, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    d = _signed(tmp_path, signer)
    assert (
        verify_evidence_directory(d, _store((other, "active"))).status
        is VerificationStatus.UNTRUSTED_KEY
    )


def test_forged_keyid_with_invalid_signature(tmp_path):
    trusted, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    d = _signed(tmp_path, attacker)
    env = json.loads((d / ENVELOPE_FILENAME).read_text())
    env["signatures"][0]["keyid"] = public_key_id(trusted.public_key())  # claim trusted key id
    r = verify_envelope(env, _store((trusted, "active")), evidence_dir=d)
    assert r.status is VerificationStatus.INVALID_SIGNATURE


def test_payload_swap_breaks_signature(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    env = json.loads((d / ENVELOPE_FILENAME).read_text())
    manifest = json.loads(base64.b64decode(env["payload"]))
    manifest["assessment_id"] = "other"
    env["payload"] = base64.b64encode(canonical_json_bytes(manifest)).decode()
    assert (
        verify_envelope(env, _store((key, "active"))).status is VerificationStatus.INVALID_SIGNATURE
    )


def test_payload_type_is_bound(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    env = json.loads((d / ENVELOPE_FILENAME).read_text())
    env["payloadType"] = "application/json"
    assert (
        verify_envelope(env, _store((key, "active"))).status
        is VerificationStatus.UNSUPPORTED_PAYLOAD_TYPE
    )


def test_revoked_key_fails_and_retired_key_still_verifies(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    assert (
        verify_evidence_directory(d, _store((key, "revoked"))).status
        is VerificationStatus.REVOKED_KEY
    )
    assert verify_evidence_directory(d, _store((key, "retired"))).verified


def test_malformed_envelopes(tmp_path):
    key = Ed25519PrivateKey.generate()
    store = _store((key, "active"))
    assert verify_envelope([], store).status is VerificationStatus.MALFORMED_ENVELOPE
    bad = {"payloadType": PAYLOAD_TYPE, "payload": "!!", "signatures": []}
    assert verify_envelope(bad, store).status is VerificationStatus.MALFORMED_ENVELOPE


# ------------------------------------------------------------------ manifest semantics
def _sign_raw(manifest_bytes: bytes, key: Ed25519PrivateKey) -> dict:
    sig = key.sign(pae(PAYLOAD_TYPE, manifest_bytes))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(manifest_bytes).decode(),
        "signatures": [
            {"keyid": public_key_id(key.public_key()), "sig": base64.b64encode(sig).decode()}
        ],
    }


def test_unsupported_manifest_version(tmp_path):
    key = Ed25519PrivateKey.generate()
    m = build_evidence_manifest(_evidence_dir(tmp_path), git_state=CLEAN, created_at=FIXED_TIME)
    m["manifest_version"] = 99
    r = verify_envelope(_sign_raw(canonical_json_bytes(m), key), _store((key, "active")))
    assert r.status is VerificationStatus.UNSUPPORTED_MANIFEST_VERSION


def test_signed_but_non_canonical_payload_rejected(tmp_path):
    key = Ed25519PrivateKey.generate()
    m = build_evidence_manifest(_evidence_dir(tmp_path), git_state=CLEAN, created_at=FIXED_TIME)
    r = verify_envelope(_sign_raw(json.dumps(m, indent=1).encode(), key), _store((key, "active")))
    assert r.status is VerificationStatus.NON_CANONICAL_PAYLOAD


def test_replay_against_other_assessment_or_commit(tmp_path):
    key = Ed25519PrivateKey.generate()
    d = _signed(tmp_path, key)
    store = _store((key, "active"))
    assert verify_evidence_directory(d, store, expected_assessment_id="assess-2").status is (
        VerificationStatus.SUBJECT_MISMATCH
    )
    assert (
        verify_evidence_directory(d, store, expected_commit="c" * 40).status
        is VerificationStatus.SUBJECT_MISMATCH
    )
    # Envelope copied into another assessment's directory: digests no longer match.
    other = _evidence_dir(tmp_path, "assess-2")
    (other / "openvex.vex.json").write_text('{"@id":"https://vexreach.org/vex/y"}')
    shutil.copy(d / ENVELOPE_FILENAME, other / ENVELOPE_FILENAME)
    assert not verify_evidence_directory(other, store).verified


@pytest.mark.parametrize(
    "state", [GitState("a" * 40, True, "git"), GitState(None, None, "not_a_repository")]
)
def test_dirty_or_unknown_source_rejected_when_clean_required(tmp_path, state):
    key = Ed25519PrivateKey.generate()
    d = _evidence_dir(tmp_path)
    write_envelope(d, sign_manifest(build_evidence_manifest(d, git_state=state), key))
    store = _store((key, "active"))
    assert (
        verify_evidence_directory(d, store, require_clean_source=True).status
        is VerificationStatus.DIRTY_SOURCE
    )
    assert verify_evidence_directory(
        d, store
    ).verified  # recorded honestly, accepted when not required


def test_symlinked_artifact_refused(tmp_path):
    d = _evidence_dir(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    try:
        (d / "link.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    with pytest.raises(ValueError, match="symbolic link"):
        build_evidence_manifest(d, git_state=CLEAN)


# ------------------------------------------------------------------ keys and trust store
def test_keygen_refuses_git_worktree_and_never_overwrites(tmp_path, monkeypatch):
    monkeypatch.delenv("VEXREACH_SIGNING_KEY_PASSPHRASE", raising=False)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(SigningError):
        generate_signing_key(repo / "keys")
    keys = tmp_path / "keys"
    # tmp_path itself may sit below a repository on developer machines; opt in explicitly.
    priv, pub, keyid = generate_signing_key(keys, allow_inside_git=True)
    assert keyid.startswith("sha256:") and priv.exists() and pub.exists()
    with pytest.raises(FileExistsError):
        generate_signing_key(keys, allow_inside_git=True)


def test_encrypted_private_key_roundtrip(tmp_path, monkeypatch):
    from packages.core.evidence import load_private_key

    monkeypatch.setenv("VEXREACH_SIGNING_KEY_PASSPHRASE", "correct horse")
    priv, _, keyid = generate_signing_key(tmp_path / "k", allow_inside_git=True)
    assert b"ENCRYPTED" in priv.read_bytes()
    assert public_key_id(load_private_key(priv).public_key()) == keyid
    monkeypatch.setenv("VEXREACH_SIGNING_KEY_PASSPHRASE", "wrong")
    with pytest.raises(SigningError):
        load_private_key(priv)


def test_trust_store_file_rejects_mismatched_keyid(tmp_path):
    key = Ed25519PrivateKey.generate()
    pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    entry = TrustStore.entry_for(pem)
    path = tmp_path / "trust.json"
    path.write_text(json.dumps({"version": 1, "keys": [entry]}))
    assert TrustStore.load(path).get(entry["keyid"]) is not None
    entry["keyid"] = "sha256:" + "0" * 64
    path.write_text(json.dumps({"version": 1, "keys": [entry]}))
    with pytest.raises(ValueError):
        TrustStore.load(path)


# ------------------------------------------------------------------ hardened git detection
_GIT = shutil.which("git") or "git"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed test argv
        [_GIT, "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_state_detects_dirty_tree_without_running_repo_filters(tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()
    (repo / ".gitattributes").write_text("*.py filter=evil\n")
    (repo / "app.py").write_text("print('a')\n")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    state = detect_git_state(repo)
    assert state.detection == "git" and state.dirty is False and state.commit

    # Repository-controlled config that executes a command when git refreshes the index.
    marker = tmp_path / "pwned"
    hook = f"sh -c 'touch {marker.as_posix()}; cat'"
    _git(repo, "config", "filter.evil.clean", hook)
    _git(repo, "config", "core.fsmonitor", f"sh -c 'touch {marker.as_posix()}'")
    (repo / "app.py").write_text("print('modified')\n")

    state = detect_git_state(repo)
    assert state.dirty is True
    assert not marker.exists(), "repository-controlled filter/fsmonitor command was executed"

    # Control: an unhardened `git status` does run the repository's command, so the
    # assertion above is meaningful on this host.
    subprocess.run(  # noqa: S603 - fixed test argv
        [_GIT, "status", "--porcelain"], cwd=repo, capture_output=True, check=False
    )
    if not marker.exists():
        pytest.skip("this git build did not execute the filter in the control run")


def test_git_state_for_non_repository(tmp_path, monkeypatch):
    # Stop discovery at tmp_path's parent in case an enclosing directory is itself a repository.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    state = detect_git_state(tmp_path)
    assert state.dirty is None and state.commit is None


# ------------------------------------------------------------------ CLI end to end
def test_cli_keygen_sign_verify_and_tamper(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from apps.cli.main import app

    monkeypatch.delenv("VEXREACH_SIGNING_KEY_PASSPHRASE", raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    runner = CliRunner()
    keys = tmp_path / "keys"
    r = runner.invoke(app, ["evidence", "keygen", "--out-dir", str(keys), "--allow-inside-git"])
    assert r.exit_code == 0, r.output
    d = _evidence_dir(tmp_path)
    key = keys / "vexreach-evidence.key.pem"
    trust = keys / "vexreach-evidence.trust.json"

    r = runner.invoke(
        app, ["evidence", "sign", str(d), "--key", str(key), "--source", str(tmp_path)]
    )
    assert r.exit_code == 0, r.output
    assert (d / ENVELOPE_FILENAME).exists()
    # Never silently overwrite an existing envelope.
    assert runner.invoke(app, ["evidence", "sign", str(d), "--key", str(key)]).exit_code == 1

    r = runner.invoke(
        app, ["evidence", "verify", str(d), "--trust-store", str(trust), "--format", "json"]
    )
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["status"] == "verified"
    # Source was not a git repository -> cleanliness unknown -> fails when clean source required.
    r = runner.invoke(
        app, ["evidence", "verify", str(d), "--trust-store", str(trust), "--require-clean-source"]
    )
    assert r.exit_code == 1

    (d / "openvex.vex.json").write_text("{}")
    r = runner.invoke(
        app, ["evidence", "verify", str(d), "--trust-store", str(trust), "--format", "json"]
    )
    assert r.exit_code == 1
    assert json.loads(r.output)["status"] == "artifact_modified"
