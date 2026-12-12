# Private-Relay Kubernetes Deployment (`k8s/`)

Kustomize-managed Kubernetes manifests deploying the verified Private-Relay v0.1 architecture (`Client -> Entry -> Middle -> Exit -> Destination`) plus privacy-preserving observability (`Prometheus` + `Grafana`) under strict **Pod Security Standards (`restricted`)**, per-node Secret separation, Calico-verified `NetworkPolicy` isolation, and cryptographic/HTTP readiness probes.

> **Verification Status Note (Days 8–10):**
> Verified live on **`kind` `v0.27.0` (Kubernetes `v1.32.2`)** with **Calico CNI `v3.29.1`**: all 6 Deployments (`destination`, `exit`, `middle`, `entry`, `prometheus`, `grafana`) `READY 1/1`, both Jobs (`keygen`, `client`) `Completed`, **12/12** live in-cluster multi-hop traffic cases, **15/15** live Calico `NetworkPolicy` allow/deny probes, live Pod restart/fail-closed/mid-flight `SIGTERM` resilience tests, live Prometheus scraping (`sum(private_relay_up) = 3`), and Grafana 10-panel dashboard verification (see [DAY_8_DEPLOYMENT_REPORT.md](../docs/DAY_8_DEPLOYMENT_REPORT.md), [DAY_9_RESILIENCE_REPORT.md](../docs/DAY_9_RESILIENCE_REPORT.md), [DAY_10_OBSERVABILITY_REPORT.md](../docs/DAY_10_OBSERVABILITY_REPORT.md)).

---

## Architecture & Isolation

| Component | Manifests | Port(s) | Secret Mount | Probe Method |
| --- | --- | --- | --- | --- |
| `destination` | `destination-deployment.yaml`, `destination-service.yaml` | `9000/TCP` | None | `relay-client --probe-http 127.0.0.1:9000` (`GET /health` HTTP 200 JSON) |
| `exit` | `exit-deployment.yaml`, `exit-service.yaml` | `9103/TCP`, `9091/TCP` (`metrics`) | `private-relay-exit-secret` -> `/run/secrets/private_key_hex` | `relay-client --probe-noise 127.0.0.1:9103 --pubkey-toml /cfg/exit.toml` |
| `middle` | `middle-deployment.yaml`, `middle-service.yaml` | `9102/TCP`, `9091/TCP` (`metrics`) | `private-relay-middle-secret` -> `/run/secrets/private_key_hex` | `relay-client --probe-noise 127.0.0.1:9102 --pubkey-toml /cfg/middle.toml` |
| `entry` | `entry-deployment.yaml`, `entry-service.yaml` | `9101/TCP`, `9091/TCP` (`metrics`) | `private-relay-entry-secret` -> `/run/secrets/private_key_hex` | `relay-client --probe-noise 127.0.0.1:9101 --pubkey-toml /cfg/entry.toml` |
| `client` | `client-job.yaml` | None | None | Runs one-shot E2E HTTP onion request to `destination:9000/health` |
| `keygen` | `keygen-job.yaml` | None | Writes initial ConfigMaps & per-node Secrets | Ephemeral `Job` using namespace-scoped `Role` |
| `prometheus` | `observability-prometheus.yaml` | `9090/TCP` | None | HTTP `/-/ready`, scrapes `private-relay-*-metrics:9091/metrics` |
| `grafana` | `observability-grafana.yaml` | `3000/TCP` | None | HTTP `/api/health`, queries `prometheus:9090`, loads 10-panel dashboard |

### Hardening Guarantees
- **PSS `restricted` Namespace:** `runAsNonRoot: true`, `runAsUser: 10001` (relays/dest/client) / `65534` (Prometheus) / `472` (Grafana), `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`.
- **Zero Secrets in Git:** `secrets.example.yaml` is intentionally excluded from `kustomization.yaml`. Relays refuse to start until unique per-deployment X25519 keys are provisioned.
- **No Secret Env Vars & Zero `subPath`:** Private keys are mounted via whole-directory `Secret` volumes (`/run/secrets/private_key_hex`, mode `0440` with `fsGroup: 10001`) enabling atomic rotation and zeroed in relay RAM upon keypair parsing.
- **Hop-Locked `NetworkPolicy` (10 policies):** `default-deny-all` + strict egress/ingress allowing ONLY `Client -> Entry(9101) -> Middle(9102) -> Exit(9103) -> Dest(9000)`, `Prometheus -> Entry/Middle/Exit(9091)`, and `Grafana -> Prometheus(9090)`. Verified under **Calico `v3.29.1`**.
- **Single-Replica Constraint (`v0.1`):** Each relay Deployment keeps `replicas: 1` (`strategy.type: Recreate`) because `v0.1` relays hold unique pinned X25519 keys and ephemeral RAM-only `CircuitTable` state.

---

## Prerequisites

1. A running Kubernetes cluster with a `NetworkPolicy`-enforcing CNI (tested on `kind v0.27.0` with `disableDefaultCNI: true` + `Calico v3.29.1`). *(Default `kindnet` accepts `NetworkPolicy` manifests without enforcing packet drops.)*
2. Local container image `private-relay:v0.1` built from `private-relay/Dockerfile`:
   ```powershell
   docker compose build
   ```
3. Make the image available inside your cluster nodes (`kind load docker-image private-relay:v0.1 --name private-relay`). Note that on Docker Desktop with containerd snapshotter enabled, multi-arch Docker Hub helper images (`alpine/kubectl:1.34.1`, `prom/prometheus:v2.53.0`, `grafana/grafana:11.1.0`) can be pre-pulled directly in the node via `crictl pull` if not pulled automatically.

---

## Deploying outside kind

> **Status: IMPLEMENTED — LIVE VERIFICATION PENDING.** The manifests below render and pass
> `scripts/check_manifests.py` for a custom namespace and registry. They have only been run
> live on the kind + Calico cluster described above. No managed Kubernetes provider (EKS, GKE,
> AKS or others) has been tested.

### What was kind-specific, and how it is handled

| Assumption | Where | Handling |
|------------|-------|----------|
| Image side-loaded with `kind load`, tag `private-relay:v0.1` | all relay workloads | Kustomize `images:` override (`newName` + `newTag`). Use an immutable tag or a digest from your registry. |
| Namespace `private-relay` hard-coded in service addresses | keygen Job args, client Job URL, Prometheus targets, Grafana datasource | Keygen and client derive `<svc>.$(POD_NAMESPACE).svc.$(CLUSTER_DOMAIN)` from the Downward API. Prometheus and Grafana use namespace-relative names (`private-relay-exit-metrics:9091`, `prometheus:9090`). `check_manifests.py` rejects any literal namespace or `cluster.local` in a service address. |
| Namespace `private-relay` hard-coded in the keygen publisher script | keygen Job | Read from `POD_NAMESPACE`; the script exits before any `kubectl` call if it is unset. |
| Cluster domain `cluster.local` | keygen and client Jobs | `CLUSTER_DOMAIN` env (default `cluster.local`). Patch it in both Jobs if your cluster uses another domain; they must match or the exit allowlist rejects the client. |
| Docker Hub helper images | Prometheus, Grafana, keygen publisher | Override with `images:` to a mirror if nodes cannot reach Docker Hub. Keep the upstream version tags. |
| `deploy-kind.ps1` / `validate-*.ps1` | scripts | kind-only by design (they refuse any other context). Outside kind, use `kubectl apply -k` with an explicit `--context`. |

For the default deployment (namespace `private-relay`, domain `cluster.local`) the derived
addresses are byte-identical to the old hard-coded ones. Existing relay identities therefore stay
valid, and keygen remains create-only.

### Cluster prerequisites

1. **A CNI that enforces `NetworkPolicy`**, both ingress and egress. Verified: Calico v3.29.1. Not
   verified: Cilium, provider-native policy engines. Without enforcement the hop isolation in
   `network-policy.yaml` is silently absent (kindnet and flannel accept the objects but drop
   nothing). Re-run the allow/deny probes from `validate-observability-netpol.ps1` (or equivalent
   `kubectl exec` probes) on the new cluster before relying on isolation.
2. **Pod Security admission** with the `restricted` profile (built in since Kubernetes 1.25).
   `namespace.yaml` sets the enforce/audit/warn labels.
3. **Cluster DNS pods labelled `k8s-app: kube-dns` in `kube-system`.** `allow-dns-egress` only
   permits UDP/TCP 53 to those pods. If your DNS runs elsewhere or under another label (for
   example NodeLocal DNSCache), patch that policy, or every relay fails to resolve its next hop.
4. **API server reachable from pods on TCP 443 or 6443.** Only the keygen Job needs this, to
   create its Secrets and ConfigMaps (`keygen-policy`). Adjust the ports if your control plane
   endpoint uses another one.
5. **Registry access** for the relay image and the three helper images. For a private registry,
   add `imagePullSecrets` to the service accounts in an overlay.
6. **No persistent storage, load balancer or Ingress** is required. All Services are
   `ClusterIP`; the entry relay is deliberately not exposed outside the cluster.

### Rendering and applying an overlay

`k8s-overlays/example-registry/` shows a namespace override plus registry images. Copy it and
replace the values. Overlays must live outside `k8s/`, because kustomize rejects an overlay
nested inside its base.
```bash
kubectl kustomize k8s-overlays/example-registry > /tmp/rendered.yaml
python3 scripts/check_manifests.py /tmp/rendered.yaml       # same gates as the base
kubectl --context <your-context> apply -f /tmp/rendered.yaml
```
Jobs are immutable. Before re-applying with a changed keygen Job template, delete only a
*finished* `private-relay-keygen` Job, as `deploy-kind.ps1` does. Never delete the identity
Secrets or ConfigMaps unless you mean to rotate (see below).

---

## Quick Start (PowerShell)

### 1. Deploy (reproducible, image pinned by commit)
```powershell
# From the repository root, context must be kind-private-relay (the script refuses otherwise).
powershell -ExecutionPolicy Bypass -File private-relay/scripts/deploy-kind.ps1 -Build
# or deploy an already built image:
powershell -ExecutionPolicy Bypass -File private-relay/scripts/deploy-kind.ps1 -Image private-relay:git-<sha12>
```
The script runs `scripts/check_manifests.py`, loads the image into kind, renders `k8s/` with the
image tag, removes only a *finished* keygen Job (Jobs are immutable), applies, waits for every
rollout and verifies each relay container runs the expected image ID. It never deletes the
namespace, Secrets, ConfigMaps or the cluster.

On a fresh namespace the keygen Job creates the three relay Secrets and four relay ConfigMaps;
relay pods start once those exist. On every later deploy the keygen Job logs
`relay identities already provisioned (7/7)` and changes nothing.

> Plain `kubectl apply -k k8s/` is also safe now: relay identity ConfigMaps are no longer part of
> the kustomization (`configmaps.example.yaml` is reference only) and the keygen publisher is
> create-only. It deploys the default `private-relay:v0.1` tag, though, so prefer the script.

### 2. Verify three-hop circuits, denials, observability and NetworkPolicies
```powershell
powershell -ExecutionPolicy Bypass -File private-relay/scripts/validate-live-e2e.ps1 -Image private-relay:git-<sha12>
powershell -ExecutionPolicy Bypass -File private-relay/scripts/validate-observability-netpol.ps1
```

### 3. Rotating relay identities (explicit, disruptive)
Identities are never rotated implicitly. If keygen logs `partial identity set (n/7)` it refuses
to run until the set is consistent. To rotate deliberately (all relays and the client config
change together, so in-flight circuits are dropped):
```powershell
kubectl --context kind-private-relay -n private-relay delete secret private-relay-entry-secret private-relay-middle-secret private-relay-exit-secret
kubectl --context kind-private-relay -n private-relay delete configmap private-relay-entry-config private-relay-middle-config private-relay-exit-config private-relay-client-config
kubectl --context kind-private-relay -n private-relay delete job private-relay-keygen --ignore-not-found
powershell -ExecutionPolicy Bypass -File private-relay/scripts/deploy-kind.ps1 -Image private-relay:git-<sha12>
kubectl --context kind-private-relay -n private-relay rollout restart deployment/private-relay-exit deployment/private-relay-middle deployment/private-relay-entry
```

### Troubleshooting
| Symptom | Cause / fix |
|---------|-------------|
| Relay pod `ContainerCreating` with missing ConfigMap/Secret | Keygen has not completed: `kubectl -n private-relay logs job/private-relay-keygen -c publish-k8s-objects` |
| Keygen exits 1 `partial identity set` | Some identity objects were deleted manually; complete the rotation procedure above |
| Node `NotReady`, "container runtime is down" after Docker Desktop restart | `docker exec private-relay-control-plane systemctl restart containerd` |
| `docker build` TLS handshake timeout | Docker Desktop's internal proxy drops handshakes intermittently; retry (never disable TLS verification) |
| Validation refuses: relay not on expected image | Redeploy with `deploy-kind.ps1 -Image ...`; the check prevents validating a stale image |
| Client Job fails with `waiting for link frame` | A hop is down (fail-closed by design); check `kubectl get pods`, readiness probes recover in ~5 s |

### 4. Access Prometheus & Grafana Locally
```powershell
kubectl port-forward -n private-relay svc/prometheus 19090:9090
# One-time: provision Grafana admin credentials (random, never committed)
pwsh scripts/new-grafana-admin-secret.ps1 -ShowPassword
kubectl port-forward -n private-relay svc/grafana 13000:3000
# Grafana: http://127.0.0.1:13000 (service port 3000; local 13000 is the single documented default)
```

### 5. Cleanup (destructive)
```powershell
# Deletes the namespace, including relay identities. Not needed for redeploys.
kubectl --context kind-private-relay delete -k k8s/
```
