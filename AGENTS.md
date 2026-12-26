# AGENTS.md — Engineering instructions for VEXReach

Applies to every human or AI agent changing this repository. `CLAUDE.md` imports this file.

## 1. Repository architecture

Two independent subsystems share one repository. Keep their security boundaries separate.

| Path | Subsystem | Stack |
|------|-----------|-------|
| `packages/core/` | VEXReach engine (discovery, intelligence, reachability, attack path, risk, OpenVEX policy, evidence) | Python 3.12+ modular monolith (ADR-001/002) |
| `apps/api`, `apps/cli` | FastAPI service and Typer CLI over `packages/core` | Python |
| `packages/core/analysis/go_worker`, `operators/` | Go static-reachability worker, Kubernetes operator | Go |
| `private-relay/` | Three-hop Noise relay: 7 crates `protocol`, `crypto`, `network`, `relay`, `client`, `cli`, `intelligence` | Rust (stable, pinned in `rust-toolchain.toml`) |
| `private-relay/k8s/` | kind deployment, Calico NetworkPolicies, Prometheus, Grafana | Kustomize |
| `frontend/` | Frontends, each self-contained with its own `package.json` and lockfile: `vexreach-console` (operator console for the API), `vexreach-web`, `relay-web`, `relay-site`, `relay-launch`. See `frontend/README.md`. | Next.js / Vite |

## 2. Development commands

```bash
# Python (from repo root)
.venv/Scripts/python.exe -m pytest -q            # unit + integration
.venv/Scripts/python.exe -m ruff check <changed files>

# Rust (from private-relay/)
cargo fmt --all -- --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --release --locked
cargo audit && cargo deny check

# Go
(cd packages/core/analysis/go_worker && go test ./...)
(cd operators/vexreach-operator && go test ./...)

# Live (authorized local cluster only; scripts refuse any other context)
powershell -File private-relay/scripts/validate-live-e2e.ps1
powershell -File private-relay/scripts/validate-observability-netpol.ps1
```

## 3. Security invariants (never weaken)

1. **Deterministic verdicts.** Only `packages/core/policies/vex_policy.py` decides OpenVEX status. LLM output, risk scores and attack-path heuristics never set or change a verdict (ADR-003/005/006).
2. **Fail closed.** `not_affected` requires: completed scan, complete SBOM, intelligence run and correlated for the finding, no advisory conflict, untruncated analysis with resolved entry points, zero unresolved dynamic calls, every candidate `NO_PATH_WITHIN_SUPPORTED_SUBSET` and `VERIFIED_IN_DEPENDENCY_SOURCE`, manifest `coverage == "complete"`, result count == declared candidate count, and trusted (non-AI, verified/high) candidate provenance. Anything else is `under_investigation`.
3. **AI boundary.** AI may *propose* candidate symbols (`source=ai_assisted_unverified`); generated manifests are `coverage="unknown"`. Application source code is never sent to an LLM. Advisories and patches are untrusted input (prompt-injection sanitized, SSRF-guarded, size/time bounded, one redirect max, HTTP 200 only).
4. **Bounded analysis.** Never import or execute target code. Graph search is ancestor-pruned and step/time bounded; budget exhaustion is `analysis_incomplete`, never a negative result.
5. **Relay crypto.** No custom primitives; Noise via `snow`; keys zeroized. Do not weaken handshake or AEAD verification for availability.
6. **Exit SSRF policy.** Every resolved address validated; connect to the exact validated `SocketAddr`; link-local/metadata always denied; test exceptions (`allow_loopback_for_test`, `allow_private_targets_for_test`) are inert without an explicit `allowed_targets` allowlist.
7. **Privacy.** Metrics/logs never contain client IPs, destinations, payloads, keys, tokens or raw circuit IDs. Metric labels are bounded (`role`, `node`, fixed `reason` enums).
8. **Secrets.** Never commit `.env`, private keys, relay identities, Kubernetes Secret values, Grafana passwords, databases, `target/`, `node_modules/`, `.venv/`, or runtime logs/evidence.

## 4. Git workflow

- Branch from `master`; one logical change per commit; conventional prefixes (`fix(...)`, `feat(...)`, `test(...)`, `ci:`, `docs:`).
- Never force-push, hard-reset, or discard someone else's uncommitted work. Preserve unrelated untracked directories.
- Do not merge to `master` without passing CI and review.

## 5. Evidence requirements

- Record exact commands, exit codes and pass/fail/skip counts. Never fabricate results, screenshots, benchmark numbers or CI outcomes.
- Historical reports in `private-relay/docs/` and `docs/development/` are preserved as written; add new dated reports instead of rewriting old measurements.
- Live evidence is written to `private-relay/evidence/` (gitignored); summarize sanitized results in a dated report.
- Status vocabulary: IMPLEMENTED AND VERIFIED · IMPLEMENTED — LIVE VERIFICATION PENDING · PARTIALLY IMPLEMENTED · BLOCKED · DEFERRED · FAILED.

## 6. Prohibited operations

- Deleting/recreating the kind cluster, production deployments, paid external services, or global system configuration changes without explicit owner approval.
- State-changing cluster operations against any context other than `kind-private-relay`.
- Contacting real cloud metadata services or unrelated external hosts in tests (use mocks and local listeners).
- Disabling tests or loosening assertions to make a build pass.

## 7. Definition of done

Implementation exists · regression tests exist and pass · integration verified at the appropriate level · invariants above intact · docs updated · evidence recorded · committed · remaining limitations disclosed. Passing tests alone is not production readiness; external security audit and independent validation are separate gates.
