#!/usr/bin/env python3
"""Static deployment-safety checks for private-relay/k8s (no cluster or kubectl required).

Reads the resources listed in k8s/kustomization.yaml, or a rendered multi-document YAML file
(`kubectl kustomize <overlay> > rendered.yaml`), and fails (exit 1) on any violation:

* identity safety: the four relay ConfigMaps are written only by the keygen Job; the keygen
  publisher is create-only and idempotent; its Role cannot update/patch/delete identities;
* re-apply safety: the only Job in the kustomization is keygen (Jobs are immutable);
* pod hardening: runAsNonRoot, RuntimeDefault seccomp, no privilege escalation, read-only
  root filesystem, all capabilities dropped, CPU/memory limits, no service-account token
  except for the keygen Job, no `latest` tags, no inline credentials;
* portability: no in-cluster DNS name with a literal namespace or cluster domain. Use a
  namespace-relative service name, or `$(POD_NAMESPACE)`/`$(CLUSTER_DOMAIN)` from the Downward
  API, so kustomize `namespace:` overrides and non-default cluster domains keep working.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

IDENTITY_CONFIGMAPS = {f"private-relay-{r}-config" for r in ("entry", "middle", "exit", "client")}
IDENTITY_SECRETS = {f"private-relay-{r}-secret" for r in ("entry", "middle", "exit")}
KEYGEN_JOB = "private-relay-keygen"
# Any `<name>.<namespace>.svc[.<domain>]` reference.
SVC_DNS_RE = re.compile(r"[\w$().-]+\.svc(?:\.[\w$().-]+)?")


def load_documents(k8s_dir: Path) -> list[dict]:
    if k8s_dir.is_file():
        rendered = yaml.safe_load_all(k8s_dir.read_text(encoding="utf-8"))
        docs = [d for d in rendered if d]
        for d in docs:
            d["__file__"] = k8s_dir.name
        return docs
    kustomization = yaml.safe_load((k8s_dir / "kustomization.yaml").read_text(encoding="utf-8"))
    docs: list[dict] = []
    for rel in kustomization["resources"]:
        for doc in yaml.safe_load_all((k8s_dir / rel).read_text(encoding="utf-8")):
            if doc:
                doc["__file__"] = rel
                docs.append(doc)
    return docs


def _pod_spec(doc: dict) -> dict | None:
    if doc.get("kind") in ("Deployment", "Job", "StatefulSet", "DaemonSet"):
        return doc["spec"]["template"]["spec"]
    return None


def check(k8s_dir: Path) -> list[str]:
    docs = load_documents(k8s_dir)
    errors: list[str] = []

    def err(doc: dict, msg: str) -> None:
        errors.append(f"{doc['__file__']}: {doc.get('kind')}/{doc['metadata']['name']}: {msg}")

    for doc in docs:
        kind, name = doc.get("kind"), doc["metadata"]["name"]
        if kind == "ConfigMap" and name in IDENTITY_CONFIGMAPS:
            err(doc, "relay identity ConfigMap must not be applied by kustomize (keygen owns it)")
        if kind == "Secret" and name in IDENTITY_SECRETS:
            err(doc, "relay identity Secret must not be in the kustomization")
        if kind == "Secret" and (doc.get("data") or doc.get("stringData")):
            err(doc, "inline Secret data in kustomization")
        if kind == "Job" and name != KEYGEN_JOB:
            err(
                doc,
                "Jobs other than keygen make `kubectl apply -k` fail (immutable); keep them out",
            )
        body = yaml.safe_dump({k: v for k, v in doc.items() if k != "__file__"}, width=10_000)
        for ref in sorted(set(SVC_DNS_RE.findall(body))):
            if "$(POD_NAMESPACE)" not in ref or "cluster.local" in ref:
                err(doc, f"hard-coded namespace or cluster domain in service address {ref!r}")
        if kind == "Role" and name == KEYGEN_JOB:
            for rule in doc.get("rules", []):
                bad = {"update", "patch", "delete", "deletecollection", "*"} & set(
                    rule.get("verbs", [])
                )
                if bad and {"configmaps", "secrets"} & set(rule.get("resources", [])):
                    err(doc, f"keygen Role must be create/get only, found {sorted(bad)}")
                if "get" in rule.get("verbs", []) and not rule.get("resourceNames"):
                    err(doc, "keygen 'get' must be limited by resourceNames")

        spec = _pod_spec(doc)
        if spec is None:
            continue
        is_keygen = kind == "Job" and name == KEYGEN_JOB
        if spec.get("automountServiceAccountToken") is not False and not is_keygen:
            err(doc, "automountServiceAccountToken must be false")
        psc = spec.get("securityContext", {})
        if psc.get("runAsNonRoot") is not True:
            err(doc, "pod securityContext.runAsNonRoot must be true")
        if psc.get("seccompProfile", {}).get("type") != "RuntimeDefault":
            err(doc, "pod seccompProfile must be RuntimeDefault")
        for c in spec.get("initContainers", []) + spec.get("containers", []):
            csc = c.get("securityContext", {})
            label = f"container {c['name']}"
            if csc.get("allowPrivilegeEscalation") is not False:
                err(doc, f"{label}: allowPrivilegeEscalation must be false")
            if csc.get("readOnlyRootFilesystem") is not True:
                err(doc, f"{label}: readOnlyRootFilesystem must be true")
            if "ALL" not in csc.get("capabilities", {}).get("drop", []):
                err(doc, f"{label}: capabilities.drop must include ALL")
            limits = c.get("resources", {}).get("limits", {})
            if not {"cpu", "memory"} <= set(limits):
                err(doc, f"{label}: cpu and memory limits required")
            image = c.get("image", "")
            if ":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest"):
                err(doc, f"{label}: image must carry an explicit, non-latest tag ({image})")
            for env in c.get("env", []):
                if re.search(r"PASSWORD|TOKEN|SECRET|KEY", env.get("name", "")) and "value" in env:
                    err(doc, f"{label}: credential-like env {env['name']} must use valueFrom")

        if is_keygen:
            script = "\n".join("\n".join(c.get("args", [])) for c in spec.get("containers", []))
            if re.search(r"kubectl\s+apply", script):
                err(doc, "keygen publisher must not use `kubectl apply` (it overwrites identities)")
            if '"$present" -eq 7' not in script or '"$present" -ne 0' not in script:
                err(
                    doc,
                    "keygen publisher must skip when all 7 objects exist and refuse partial sets",
                )
    return errors


def main() -> int:
    k8s_dir = (
        Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "k8s"
    )
    errors = check(k8s_dir)
    for e in errors:
        print(f"FAIL {e}")
    print(f"{len(load_documents(k8s_dir))} documents checked, {len(errors)} violation(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
