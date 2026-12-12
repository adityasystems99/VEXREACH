"""Runtime trace ingestion and conservative symbol correlation.

Runtime evidence is one-directional: a confirmed execution of a candidate vulnerable symbol can
support ``affected`` (RULE_03); the absence of an observation never supports ``not_affected``,
whatever the reported coverage. This module only correlates already-collected, structured traces.
It never executes target code; collection must happen in a separately authorized, isolated
environment (see docs/development/RUNTIME_EVIDENCE.md).
"""

from __future__ import annotations

from packages.core.models.discovery import DiscoveryResult
from packages.core.models.extensions import (
    RuntimeEvidenceReport,
    RuntimeObservationRecord,
)

MAX_RUNTIME_OBSERVATIONS = 50_000


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


class RuntimeEvidenceCorrelator:
    """Correlates structured runtime symbol traces against discovered vulnerabilities."""

    def __init__(self, max_observations: int = MAX_RUNTIME_OBSERVATIONS) -> None:
        self._max = max_observations

    def ingest_observations(
        self,
        discovery_result: DiscoveryResult,
        observations: list[RuntimeObservationRecord],
        *,
        coverage_percent: float | None = None,
    ) -> tuple[DiscoveryResult, RuntimeEvidenceReport, dict[str, list[str]]]:
        """Correlate observed symbols with candidate vulnerable symbols without asserting safety on
        misses.
        """
        received = len(observations)
        truncated = received > self._max
        bounded = observations[: self._max]
        pkg_version = {p.package_id: p.version for p in discovery_result.packages}

        by_symbol: dict[str, list[RuntimeObservationRecord]] = {}
        for obs in bounded:
            by_symbol.setdefault(obs.qualified_symbol, []).append(obs)

        matched_vids: list[str] = []
        unverified: list[str] = []
        rejected: dict[str, str] = {}
        runtime_map: dict[str, list[str]] = {}

        if discovery_result.reachability is not None:
            for rr in discovery_result.reachability.results:
                if rr.candidate_symbol is None:
                    continue
                qname = rr.candidate_symbol.qualified_name
                assessed_version = pkg_version.get(rr.package_id or "")
                for obs in by_symbol.get(qname, []):
                    if obs.package_name is not None and _norm(obs.package_name) != _norm(
                        rr.package_name
                    ):
                        rejected[obs.observation_id] = (
                            f"package_identity_mismatch: observed {obs.package_name}, "
                            f"assessed {rr.package_name}"
                        )
                        continue
                    if (
                        obs.package_version is not None
                        and assessed_version is not None
                        and obs.package_version != assessed_version
                    ):
                        rejected[obs.observation_id] = (
                            f"package_version_mismatch: observed {obs.package_version}, "
                            f"assessed {assessed_version}"
                        )
                        continue
                    rejected.pop(obs.observation_id, None)
                    if rr.vulnerability_id not in matched_vids:
                        matched_vids.append(rr.vulnerability_id)
                    if obs.package_name is None and rr.vulnerability_id not in unverified:
                        unverified.append(rr.vulnerability_id)
                    symbols = runtime_map.setdefault(rr.vulnerability_id, [])
                    if qname not in symbols:
                        symbols.append(qname)

        if coverage_percent is None:
            coverage_status = "unknown"
        elif coverage_percent >= 100.0 and not truncated:
            coverage_status = "reported_complete"
        else:
            coverage_status = "partial"

        limitations = [
            "Absence of runtime observation NEVER proves unreachability; low traffic or untested "
            "code paths may omit execution."
        ]
        if truncated:
            limitations.append(
                f"Only the first {self._max} of {received} observations were correlated."
            )
        if unverified:
            limitations.append(
                "Some matches rely on symbol name only (no package identity in the trace)."
            )

        report = RuntimeEvidenceReport(
            assessment_id=discovery_result.assessment_id,
            observations=bounded,
            matched_vulnerability_ids=matched_vids,
            instrumentation_coverage_percent=coverage_percent,
            instrumentation_limitations=limitations,
            coverage_status=coverage_status,  # type: ignore[arg-type]
            observations_received=received,
            observations_truncated=truncated,
            rejected_observations=rejected,
            identity_unverified_vulnerability_ids=unverified,
        )
        updated = discovery_result.model_copy(update={"runtime_evidence": report})
        return updated, report, runtime_map
