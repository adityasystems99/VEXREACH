# Runtime evidence (2026-12-11)

`packages/core/engines/runtime` correlates **already collected**, structured traces
(`RuntimeObservationRecord`) with static candidate symbols. It never executes target code.

## Rules

| Situation | Effect on OpenVEX |
|-----------|-------------------|
| A candidate vulnerable symbol was observed and the trace's package identity (if given) matches the assessed package/version | `affected` via RULE_03, even without a static path |
| Observation names a different package or version | Rejected; the reason is recorded in `rejected_observations`; the verdict is unchanged |
| Observation has no package identity | Accepted on symbol name only and listed in `identity_unverified_vulnerability_ids` |
| Symbol not observed, at any reported coverage (unknown, 0%, partial, 100%) | No effect. Absence of execution never supports `not_affected` |

Collection is bounded (50,000 observations; truncation is reported). `coverage_status` is
`unknown`, `partial` or `reported_complete`. "Reported" means stated by the instrumentation,
not verified by VEXReach.

## Collection (not implemented in this repository)

Running a target application to gather traces is **not** performed by VEXReach. Any collector
must run in a separately authorized, isolated environment with: non-root user, no network by
default, CPU/memory/time limits, read-only source mounts, no Docker socket, no host credential
mounts, and seccomp/AppArmor confinement. If that isolation cannot be guaranteed, do not run
the target.
