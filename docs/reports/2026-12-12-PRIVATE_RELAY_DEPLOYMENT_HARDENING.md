# Private Relay deployment hardening: verification report (2026-12-12)

Scope: the `private-relay/SECURITY_REVIEW.md` follow-up on branch
`feat/vexreach-integrated-hardening`. Baseline `12106e0`. Deployed and validated image:
`private-relay:git-fd251f4a5492` (kind node image ID
`sha256:07a5185069ff9fd0129f1443ceac333140998e04c5bcf5130f1359c1c54f6330`). Evidence is under
`private-relay/evidence/` (gitignored).

## Issues fixed

| ID | Severity | Issue | Fix | Verified by |
|----|----------|-------|-----|-------------|
| SEC-206 | High | Re-applying `k8s/` more than 10 minutes after install re-ran keygen with `kubectl apply`, silently regenerating and overwriting all relay keys | Create-only, idempotent publisher (7/7 → no-op, partial → refuse); Role is `create` plus named `get` only | Read-only `kubectl diff -k` reproduced the issue before the fix; pytest runs the real script against a fake kubectl; live deploy logged `already provisioned (7/7)` and Secret/ConfigMap resourceVersions were unchanged (1322/1326/1332, 1288/1315) |
| SEC-207 | High | Zero-key `configmaps.yaml` in the kustomization reverted live relay ConfigMaps on every apply | Moved to `configmaps.example.yaml`; `check_manifests.py` gate in CI and pytest | 12 manifest tests |
| SEC-208 | Medium | Mutable `v0.1` tag; deploys not reproducible | Kustomize `images:` block; `deploy-kind.ps1` (commit tag, image-ID verification) | Live deploy, exit 0 |
| SEC-205 | Low | Exit dialed only `resolved[0]` | Up to 4 validated addresses, connect phase only | 2 Rust tests |
| Drift | Medium | Live cluster lacked 5 ServiceAccounts, 4 PDBs and the `prometheus-alerts` ConfigMap from the tracked manifests | Reconciled by the deploy | Apply output (`created`) |
| Script | Low | PowerShell 5.1 treated `kind load` stderr as fatal | `Invoke-Native` judges by exit code only | Re-run, exit 0 |

## Results

| Check | Command | Exit | Result |
|-------|---------|------|--------|
| Rust fmt / clippy `-D warnings` | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 / 0 | pass |
| Rust tests | `cargo test --workspace --locked` | 0 | 91 passed, 0 failed, 0 ignored (was 89; one earlier run hit a Windows file lock, os error 1224, and was re-run) |
| Python tests | `pytest -q` | 0 | 229 passed, 3 skipped (Trivy absent; two symlink tests lack privilege) |
| Manifest gates | `python private-relay/scripts/check_manifests.py` | 0 | 44 documents, 0 violations |
| Deploy | `deploy-kind.ps1 -Build`, then `-Image private-relay:git-fd251f4a5492` | 1, then 0 | the first run hit the stderr bug (no cluster changes); the second deployed and verified image IDs |
| Live E2E | `validate-live-e2e.ps1 -Image …` (`live/20261211T224731Z`) | 0 | 5/5 HTTP 200; 3/3 denial probes; all exact deltas PASS |
| Observability + NetworkPolicy | `validate-observability-netpol.ps1` (`observability/20261211T224859Z`) | 0 | PASS (3 targets up, 17 queries, 17/17 probes) |
| Fail-closed / recovery | middle and exit scaled to 0 and back | n/a | Jobs failed while a hop was down (16 s / 11 s); Ready in 5.0 s / 4.6 s; next request completed |

## Not verified / remaining

- Live link rekey: the interval is 3600 s of process time, which does not advance while the
  Docker VM sleeps, and the pods were just redeployed. It is covered by the Rust integration test only.
- Fuzzing and sanitizers, external cryptographic review, a penetration test, multi-node or WAN
  soak tests, and multi-replica routing have not been done (KI-09).
- Unfixed Debian base CVEs (no fix available) remain; see the Phase 2 report.
- Exit still trusts the OS resolver; passive correlation and colluding relays remain
  architectural limits (KI-01, KI-02).

## Release decision

**Local deployment validated.** This is not a production-oriented release candidate: external
audit, fuzzing and multi-node validation are outstanding.
