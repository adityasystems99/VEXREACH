"""Readiness (/readyz) vs liveness (/healthz) semantics for the FastAPI backend."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from apps.api.main import create_app
from packages.core.config.settings import Settings


def _client(tmp_path: Path, **overrides) -> TestClient:
    cfg = dict(
        storage_path=tmp_path / "state" / "vexreach.db",
        default_output_dir=tmp_path / "out",
        api_auth_enabled=True,
        api_keys=SecretStr("viewer-tok:viewer"),
    )
    cfg.update(overrides)
    return TestClient(create_app(Settings(**cfg)))


@pytest.mark.integration
def test_ready_when_storage_evidence_and_auth_are_usable(tmp_path: Path) -> None:
    r = _client(tmp_path).get("/readyz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["checks"] == {
        "sqlite_storage": True,
        "evidence_dir": True,
        "auth_configured": True,
    }


@pytest.mark.integration
def test_ready_without_keys_when_auth_is_disabled(tmp_path: Path) -> None:
    r = _client(tmp_path, api_auth_enabled=False, api_keys=None).get("/readyz")
    assert r.status_code == 200
    assert r.json()["checks"]["auth_configured"] is True


@pytest.mark.integration
def test_degraded_when_auth_enabled_without_keys(tmp_path: Path) -> None:
    client = _client(tmp_path, api_keys=None)
    r = client.get("/readyz")
    assert r.status_code == 503
    assert r.json()["status"] == "degraded"
    assert r.json()["checks"]["auth_configured"] is False
    # Liveness is independent of dependencies: the process is alive, just not ready.
    assert client.get("/healthz").status_code == 200


@pytest.mark.integration
def test_degraded_when_evidence_dir_is_unusable(tmp_path: Path) -> None:
    blocker = tmp_path / "out"
    blocker.write_text("not a directory", encoding="utf-8")
    client = _client(tmp_path, default_output_dir=blocker)
    r = client.get("/readyz")
    assert r.status_code == 503
    body = r.json()
    assert body["checks"]["evidence_dir"] is False
    assert body["output_dir_accessible"] is False
    assert body["checks"]["sqlite_storage"] is True
    assert client.get("/healthz").status_code == 200


@pytest.mark.integration
def test_unavailable_when_sqlite_store_cannot_be_opened(tmp_path: Path) -> None:
    # A directory where the database file should be: SQLite cannot open it.
    # Point the readiness probe at it rather than deleting the live job-store file,
    # which Windows may still hold open.
    db_as_dir = tmp_path / "broken" / "vexreach.db"
    db_as_dir.mkdir(parents=True)
    client = _client(tmp_path)
    app_settings = client.app.state.settings
    client.app.state.settings = app_settings.model_copy(update={"storage_path": db_as_dir})
    r = client.get("/readyz")
    assert r.status_code == 503
    body = r.json()
    assert body["checks"]["sqlite_storage"] is False
    assert body["storage_writable"] is False
    assert client.get("/healthz").status_code == 200


@pytest.mark.integration
def test_readiness_body_exposes_no_paths_or_secrets(tmp_path: Path) -> None:
    text = _client(tmp_path).get("/readyz").text
    assert str(tmp_path) not in text
    assert "viewer-tok" not in text
