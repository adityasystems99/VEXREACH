"""Regression tests for private-relay/scripts/check_manifests.py (deployment safety gates)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
K8S = REPO / "private-relay" / "k8s"

_spec = importlib.util.spec_from_file_location(
    "check_manifests", REPO / "private-relay" / "scripts" / "check_manifests.py"
)
check_manifests = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(check_manifests)


@pytest.fixture
def k8s_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "k8s"
    shutil.copytree(K8S, dst)
    return dst


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, old
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_current_manifests_pass():
    assert check_manifests.check(K8S) == []


def test_zero_key_configmaps_in_kustomization_are_rejected(k8s_copy):
    _edit(
        k8s_copy / "kustomization.yaml", "resources:\n", "resources:\n  - configmaps.example.yaml\n"
    )
    errors = check_manifests.check(k8s_copy)
    assert any("identity ConfigMap" in e for e in errors)


def test_extra_job_in_kustomization_is_rejected(k8s_copy):
    _edit(k8s_copy / "kustomization.yaml", "resources:\n", "resources:\n  - client-job.yaml\n")
    assert any("Jobs other than keygen" in e for e in check_manifests.check(k8s_copy))


def test_keygen_apply_publisher_is_rejected(k8s_copy):
    _edit(
        k8s_copy / "keygen-job.yaml",
        'kubectl create secret generic "private-relay-$r-secret"',
        'kubectl apply secret generic "private-relay-$r-secret"',
    )
    assert any("kubectl apply" in e for e in check_manifests.check(k8s_copy))


def test_keygen_without_idempotency_guard_is_rejected(k8s_copy):
    _edit(k8s_copy / "keygen-job.yaml", 'if [ "$present" -eq 7 ]; then', "if false; then")
    assert any("skip when all 7" in e for e in check_manifests.check(k8s_copy))


def test_keygen_role_with_update_is_rejected(k8s_copy):
    _edit(k8s_copy / "keygen-job.yaml", 'verbs: ["get"]', 'verbs: ["get", "update", "patch"]')
    assert any("create/get only" in e for e in check_manifests.check(k8s_copy))


@pytest.mark.parametrize(
    ("old", "new", "needle"),
    [
        ("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false", "readOnlyRootFilesystem"),
        (
            "allowPrivilegeEscalation: false",
            "allowPrivilegeEscalation: true",
            "allowPrivilegeEscalation",
        ),
        ("automountServiceAccountToken: false", "automountServiceAccountToken: true", "automount"),
    ],
)
def test_pod_hardening_regressions_are_rejected(k8s_copy, old, new, needle):
    _edit(k8s_copy / "exit-deployment.yaml", old, new)
    assert any(needle in e for e in check_manifests.check(k8s_copy))


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX sh not available")
@pytest.mark.parametrize(
    ("existing", "expected_exit", "expected_creates"),
    [(7, 0, 0), (0, 0, 7), (3, 1, 0)],
)
def test_keygen_publisher_script_is_idempotent(tmp_path, existing, expected_exit, expected_creates):
    """Run the real publisher script against a fake kubectl that records calls."""
    import yaml

    docs = list(yaml.safe_load_all((K8S / "keygen-job.yaml").read_text(encoding="utf-8")))
    job = next(d for d in docs if d and d.get("kind") == "Job")
    script = job["spec"]["template"]["spec"]["containers"][0]["args"][0]

    names = [
        "private-relay-entry-config",
        "private-relay-middle-config",
        "private-relay-exit-config",
        "private-relay-client-config",
        "private-relay-entry-secret",
        "private-relay-middle-secret",
        "private-relay-exit-secret",
    ]
    log = tmp_path / "calls.log"
    present = " ".join(names[:existing])
    # kubectl is a shell function (takes precedence over PATH), so the real binary can never be
    # reached; KUBECONFIG points nowhere as a second guard.
    runner = tmp_path / "run.sh"
    runner.write_text(
        "export KUBECONFIG=/nonexistent/kubeconfig\n"
        "export POD_NAMESPACE=relay-test\n"
        "kubectl() {\n"
        f'  echo "$*" >> "{log.as_posix()}"\n'
        '  if [ "$1" = get ]; then\n'
        f'    for n in {present}; do if [ "$3" = "$n" ]; then echo "$2/$3"; fi; done\n'
        "  fi\n"
        "  return 0\n"
        "}\n"
        f"set -eu\n{script}",
        encoding="utf-8",
        newline="\n",
    )
    proc = subprocess.run(  # noqa: S603 - local test script
        [shutil.which("sh") or "sh", runner.as_posix()], capture_output=True, text=True, check=False
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert proc.returncode == expected_exit, proc.stderr
    assert sum(1 for c in calls if c.startswith("create")) == expected_creates
    assert not any(c.startswith(("apply", "replace", "patch", "delete")) for c in calls)
    # The namespace comes from the Downward API, never a hard-coded value.
    assert all("-n relay-test" in c for c in calls)


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX sh not available")
def test_keygen_publisher_refuses_to_run_without_namespace(tmp_path):
    import yaml

    docs = list(yaml.safe_load_all((K8S / "keygen-job.yaml").read_text(encoding="utf-8")))
    job = next(d for d in docs if d and d.get("kind") == "Job")
    script = job["spec"]["template"]["spec"]["containers"][0]["args"][0]
    log = tmp_path / "calls.log"
    runner = tmp_path / "run.sh"
    runner.write_text(
        "export KUBECONFIG=/nonexistent/kubeconfig\n"
        "unset POD_NAMESPACE\n"
        f'kubectl() {{ echo "$*" >> "{log.as_posix()}"; return 0; }}\n'
        f"set -eu\n{script}",
        encoding="utf-8",
        newline="\n",
    )
    proc = subprocess.run(  # noqa: S603 - local test script
        [shutil.which("sh") or "sh", runner.as_posix()], capture_output=True, text=True, check=False
    )
    assert proc.returncode != 0
    assert not log.exists()


def _keygen_args(k8s_dir: Path) -> list[str]:
    import yaml

    docs = yaml.safe_load_all((k8s_dir / "keygen-job.yaml").read_text(encoding="utf-8"))
    job = next(d for d in docs if d and d.get("kind") == "Job")
    return job["spec"]["template"]["spec"]["initContainers"][0]["args"]


def test_keygen_and_client_derive_addresses_from_namespace():
    import yaml

    args = _keygen_args(K8S)
    allow = args[args.index("--allow-target") + 1]
    assert allow == "private-relay-destination.$(POD_NAMESPACE).svc.$(CLUSTER_DOMAIN):9000"
    client = next(
        d
        for d in yaml.safe_load_all((K8S / "client-job.yaml").read_text(encoding="utf-8"))
        if d and d.get("kind") == "Job"
    )
    c = client["spec"]["template"]["spec"]["containers"][0]
    url = c["args"][c["args"].index("--url") + 1]
    # The client's destination must stay inside the exit's allowlist.
    assert url == f"http://{allow}/health"
    env = {e["name"]: e for e in c["env"]}
    assert env["POD_NAMESPACE"]["valueFrom"]["fieldRef"]["fieldPath"] == "metadata.namespace"


@pytest.mark.parametrize(
    ("file", "old", "new"),
    [
        (
            "keygen-job.yaml",
            "private-relay-exit.$(POD_NAMESPACE).svc.$(CLUSTER_DOMAIN):9103",
            "private-relay-exit.private-relay.svc.$(CLUSTER_DOMAIN):9103",
        ),
        (
            "keygen-job.yaml",
            "private-relay-exit.$(POD_NAMESPACE).svc.$(CLUSTER_DOMAIN):9103",
            "private-relay-exit.$(POD_NAMESPACE).svc.cluster.local:9103",
        ),
        (
            "observability-prometheus.yaml",
            '"private-relay-exit-metrics:9091"',
            '"private-relay-exit-metrics.private-relay.svc:9091"',
        ),
    ],
)
def test_hard_coded_service_addresses_are_rejected(k8s_copy, file, old, new):
    _edit(k8s_copy / file, old, new)
    assert any("hard-coded namespace" in e for e in check_manifests.check(k8s_copy))


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl (kustomize) not available")
def test_example_registry_overlay_renders_and_passes(tmp_path):
    overlay = REPO / "private-relay" / "k8s-overlays" / "example-registry"
    proc = subprocess.run(  # noqa: S603 - local render, no cluster access
        [shutil.which("kubectl") or "kubectl", "kustomize", str(overlay)],
        capture_output=True,
        text=True,
        check=True,
    )
    rendered = tmp_path / "rendered.yaml"
    rendered.write_text(proc.stdout, encoding="utf-8")
    assert check_manifests.check(rendered) == []
    docs = check_manifests.load_documents(rendered)
    namespaced = [d for d in docs if d["kind"] != "Namespace"]
    assert {d["metadata"]["namespace"] for d in namespaced} == {"relay-staging"}
    assert [d["metadata"]["name"] for d in docs if d["kind"] == "Namespace"] == ["relay-staging"]
    images = {
        c["image"]
        for d in docs
        if d["kind"] in ("Deployment", "Job")
        for c in d["spec"]["template"]["spec"].get("initContainers", [])
        + d["spec"]["template"]["spec"]["containers"]
    }
    assert all(i.startswith("registry.example.com/") for i in images), images
