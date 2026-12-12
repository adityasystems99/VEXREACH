# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

---

## Reporting a Vulnerability

The VEXReach team takes security vulnerabilities seriously.

If you discover a security vulnerability in VEXReach (such as an execution escape, AST parser bypass, untrusted input vulnerability, or prompt injection vulnerability in advisory processing):

1. **Do NOT open a public GitHub issue.**
2. Report the vulnerability privately by emailing: `security@vexreach.org` (or via GitHub Private Vulnerability Reporting).
3. Include:
   - A description of the vulnerability.
   - Steps to reproduce the issue (proof-of-concept repository or test payload).
   - Potential impact of the issue.

We will acknowledge receipt within 48 hours and provide a timeline for triage and remediation.

---

## Security Guarantees and Non-Guarantees

Tested guarantees (see `AGENTS.md` §3 and `docs/reports/2026-12-11-INTEGRATED_HARDENING_REPORT.md`):
- OpenVEX verdicts are produced only by the deterministic policy engine; LLM output, risk scores and attack-path heuristics cannot set or relax a verdict.
- `not_affected` is emitted only under the full completeness gate; every gap yields `under_investigation`.
- Target application code is parsed, never imported or executed, and is never sent to an LLM provider.
- Private Relay exit connects only to the exact validated address; metadata/link-local addresses are always denied.

Non-guarantees:
- No independent external security audit has been performed.
- Static reachability does not prove exploitability; absence of a path is only claimed within the supported analysis subset.
- SHA-256 evidence hashes alone provide integrity checking only. `vexreach evidence sign|verify` (ADR-007) adds authenticity against a verifier-supplied trust store; it does not make storage immutable, does not provide trusted timestamps, and offers no protection if the signing key or trust store is compromised.
- Private Relay does not resist global passive traffic correlation or colluding relays and is not production-ready.
