"""deploy/railway/deployment-manifest.json must stay true to the files it describes."""

import json
import re
from pathlib import Path

import pytest

from packages.core.config.settings import Settings

REPO = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO / "deploy" / "railway" / "deployment-manifest.json"


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _components(manifest: dict) -> list[dict]:
    return manifest["components"]


def test_component_ids_are_unique(manifest):
    ids = [c["id"] for c in _components(manifest)]
    assert len(ids) == len(set(ids))


def test_every_dockerfile_exists(manifest):
    for comp in _components(manifest):
        dockerfile = comp["build"].get("dockerfile")
        if not dockerfile:
            continue
        root = REPO / comp["build"]["root_directory"].strip("/")
        assert (root / dockerfile).is_file(), f"{comp['id']}: {root / dockerfile} is missing"


def test_listen_port_matches_dockerfile_expose(manifest):
    for comp in _components(manifest):
        port = comp["runtime"].get("listen_port")
        dockerfile = comp["build"].get("dockerfile")
        if port is None or not dockerfile:
            continue
        text = (REPO / comp["build"]["root_directory"].strip("/") / dockerfile).read_text(
            encoding="utf-8"
        )
        exposed = [int(p) for p in re.findall(r"^EXPOSE\s+(\d+)", text, flags=re.MULTILINE)]
        assert port in exposed, f"{comp['id']}: manifest says {port}, Dockerfile exposes {exposed}"


def test_api_variables_are_real_settings_fields(manifest):
    api = next(c for c in _components(manifest) if c["id"] == "vexreach-api")
    fields = set(Settings.model_fields)
    for var in api["environment"]:
        name = var["name"]
        assert name.startswith("VEXREACH_"), name
        assert name.removeprefix("VEXREACH_").lower() in fields, f"{name} is not a Settings field"


def test_api_dockerfile_sets_the_documented_defaults(manifest):
    api = next(c for c in _components(manifest) if c["id"] == "vexreach-api")
    text = (REPO / api["build"]["dockerfile"]).read_text(encoding="utf-8")
    entrypoint = (REPO / "docker-entrypoint.py").read_text(encoding="utf-8")
    for var in api["environment"]:
        if var["name"] in {
            "VEXREACH_ENVIRONMENT",
            "VEXREACH_STORAGE_PATH",
            "VEXREACH_DEFAULT_OUTPUT_DIR",
        }:
            assert f"{var['name']}={var['value']}" in text
    assert 'os.environ.setdefault("VEXREACH_API_AUTH_ENABLED", "true")' in entrypoint


def test_api_image_uses_locked_dependencies_and_least_privilege(manifest):
    api = next(c for c in _components(manifest) if c["id"] == "vexreach-api")
    text = (REPO / api["build"]["dockerfile"]).read_text(encoding="utf-8")
    assert "pip install --no-cache-dir --require-hashes" in text
    assert "-r requirements/runtime.lock" in text
    assert "VEXREACH_GO_ANALYZER_BINARY_PATH=/usr/local/bin/vexreach-go-analyze" in text
    assert 'ENTRYPOINT ["python", "/usr/local/bin/docker-entrypoint.py"]' in text
    assert api["runtime"]["runs_as"].startswith("API runs as uid 10001")


def test_secrets_are_placeholders_and_never_public(manifest):
    for comp in _components(manifest):
        names = [v["name"] for v in comp["environment"]]
        assert len(names) == len(set(names)), f"{comp['id']}: duplicate variable"
        for var in comp["environment"]:
            if var["secret"]:
                assert var["value"].startswith("<"), f"{var['name']} must be a <placeholder>"
                assert not var["name"].startswith("NEXT_PUBLIC_"), var["name"]
            assert var["scope"] in {"build", "runtime"}, var["name"]


def test_web_variables_are_read_by_the_code(manifest):
    for comp_id in ("vexreach-web", "relay-web"):
        comp = next(c for c in _components(manifest) if c["id"] == comp_id)
        src = REPO / comp["build"]["root_directory"].strip("/") / "src"
        assert src.is_dir(), f"{comp_id}: {src} is missing"
        code = "\n".join(
            p.read_text(encoding="utf-8", errors="ignore")
            for p in src.rglob("*")
            if p.suffix in {".ts", ".tsx"}
        )
        for var in comp["environment"]:
            assert var["name"] in code, f"{comp_id}: {var['name']} is never read in {src}"


def test_relay_demo_ports_match_the_startup_script(manifest):
    demo = next(c for c in _components(manifest) if c["id"] == "private-relay-demo")
    script = (REPO / "private-relay" / "railway-start.sh").read_text(encoding="utf-8")
    assert demo["runtime"]["public_access"] is False
    for addr in demo["runtime"]["internal_addresses"].values():
        assert addr.startswith("127.0.0.1:")
        assert addr in script, f"{addr} is not used by railway-start.sh"
