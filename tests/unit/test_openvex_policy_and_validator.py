"""Unit tests for OpenVEX 0.2.0 schema invariants and deterministic fail-closed policy."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from packages.core.engines.openvex import (
    validate_openvex_document,
    validate_openvex_json_payload,
)
from packages.core.models.discovery import (
    AssessmentTarget,
    DiscoveryResult,
    PackageRecord,
    SBOMCompletenessStatus,
    SBOMRecord,
    ScanMetadata,
    ScanStatus,
    VulnerabilityRecord,
)
from packages.core.models.intelligence import (
    CorrelationOutcome,
    IntelligenceStatus,
    VersionMatchStatus,
    VulnerabilityIntelligence,
    VulnerabilityIntelligenceReport,
)
from packages.core.models.openvex import VEXJustification, VEXStatement, VEXStatus
from packages.core.models.reachability import (
    CandidateVulnerableSymbol,
    CodeLocation,
    DependencySymbolResolutionStatus,
    EntryPoint,
    ReachabilityResult,
    ReachabilityState,
    StaticReachabilityReport,
    SymbolConfidence,
    SymbolSource,
    UnresolvedCall,
)
from packages.core.policies.vex_policy import evaluate_vex_policy


def _base_discovery(
    *,
    vuln_id: str = "CVE-2020-14343",
    scan_status: ScanStatus = ScanStatus.COMPLETED,
    sbom_status: SBOMCompletenessStatus = SBOMCompletenessStatus.COMPLETE,
    intel_conflict: bool = False,
    reach_state: ReachabilityState = ReachabilityState.REACHABLE,
    dep_status: DependencySymbolResolutionStatus = (
        DependencySymbolResolutionStatus.VERIFIED_IN_DEPENDENCY_SOURCE
    ),
    unresolved: bool = False,
    files_failed: int = 0,
    truncated: bool = False,
    coverage: str = "complete",
    symbols_declared: int | None = 1,
    cand_source: SymbolSource = SymbolSource.CURATED_ADVISORY_ANALYSIS,
    cand_confidence: SymbolConfidence = SymbolConfidence.VERIFIED,
    include_vuln_intel: bool = True,
    include_intel_report: bool = True,
) -> DiscoveryResult:
    pkg = PackageRecord(
        package_id="pkg:pypi/PyYAML@5.4.1",
        name="PyYAML",
        version="5.4.1",
        ecosystem="pypi",
        purl="pkg:pypi/PyYAML@5.4.1",
    )
    vuln = VulnerabilityRecord(
        vulnerability_id=vuln_id,
        package_id=pkg.package_id,
        fixed_version="6.0",
        source="trivy",
    )
    intel = VulnerabilityIntelligenceReport(
        assessment_id="test-a1",
        intelligence_status=(
            IntelligenceStatus.PARTIALLY_ENRICHED if intel_conflict else IntelligenceStatus.ENRICHED
        ),
        conflicting_records=1 if intel_conflict else 0,
        vulnerabilities=[
            VulnerabilityIntelligence(
                vulnerability_id=vuln_id,
                canonical_id=vuln_id,
                aliases=["PYSEC-2021-142"],
                package_id=pkg.package_id,
                fixed_versions=["6.0"],
                overall_correlation=(
                    CorrelationOutcome.CONFLICTING_EVIDENCE
                    if intel_conflict
                    else CorrelationOutcome.EXACT_IDENTIFIER_MATCH
                ),
                overall_version_status=(
                    VersionMatchStatus.NOT_AFFECTED
                    if intel_conflict
                    else VersionMatchStatus.AFFECTED
                ),
                intelligence_status=IntelligenceStatus.ENRICHED,
            )
        ]
        if include_vuln_intel
        else [],
    )
    cand = CandidateVulnerableSymbol(
        module="yaml",
        qualified_name="yaml.load",
        source=cand_source,
        confidence=cand_confidence,
    )
    u_calls = (
        [
            UnresolvedCall(
                caller="app.main",
                raw_expression="getattr(yaml, mode)",
                category="dynamic_attribute_lookup",
                reason="Dynamic getattr",
                location=CodeLocation(file="app.py", line=3),
            )
        ]
        if unresolved
        else []
    )
    reach = StaticReachabilityReport(
        files_discovered=1,
        files_parsed=1 if files_failed == 0 else 0,
        files_failed=files_failed,
        truncated=truncated,
        entry_points=[
            EntryPoint(qualified_name="app.main", module="app", source="python_main_block")
        ],
        results=[
            ReachabilityResult(
                vulnerability_id=vuln_id,
                package_id=pkg.package_id,
                package_name="PyYAML",
                ecosystem="pypi",
                candidate_symbol=cand
                if reach_state != ReachabilityState.MISSING_CANDIDATE_SYMBOLS
                else None,
                dependency_symbol_status=dep_status,
                entry_point="app.main" if reach_state == ReachabilityState.REACHABLE else None,
                reachable=(
                    True
                    if reach_state == ReachabilityState.REACHABLE
                    else (
                        False
                        if reach_state == ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET
                        else None
                    )
                ),
                state=reach_state,
                path=["app.main", "yaml.load"]
                if reach_state == ReachabilityState.REACHABLE
                else [],
                path_length=1 if reach_state == ReachabilityState.REACHABLE else None,
                unresolved_calls=u_calls,
                candidate_manifest_coverage=coverage,
                candidate_symbols_declared=symbols_declared,
            )
        ],
        unresolved_calls=u_calls,
    )
    return DiscoveryResult(
        assessment_id="test-a1",
        target=AssessmentTarget(target_path="."),
        scan_metadata=ScanMetadata(scan_status=scan_status),
        sbom=SBOMRecord(completeness_status=sbom_status, packages=[pkg.package_id]),
        packages=[pkg],
        vulnerabilities=[vuln],
        intelligence=intel if include_intel_report else None,
        reachability=reach,
    )


@pytest.mark.unit
def test_openvex_statement_schema_invariants_and_validator() -> None:
    # not_affected without justification OR impact_statement must fail
    with pytest.raises(ValidationError, match="not_affected"):
        VEXStatement(
            vulnerability={"name": "CVE-2020-14343"},
            products=["pkg:pypi/PyYAML@5.4.1"],
            status=VEXStatus.NOT_AFFECTED,
        )

    # affected carrying justification must fail
    with pytest.raises(ValidationError, match="justification"):
        VEXStatement(
            vulnerability={"name": "CVE-2020-14343"},
            products=["pkg:pypi/PyYAML@5.4.1"],
            status=VEXStatus.AFFECTED,
            justification=VEXJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH,
        )

    ok_bad, errs = validate_openvex_json_payload(
        {
            "@context": "https://wrong.example",
            "@id": "",
            "timestamp": "not-iso",
            "version": 0,
            "statements": [{"vulnerability": {}, "products": [], "status": "bogus"}],
        }
    )
    assert not ok_bad
    assert len(errs) >= 4


@pytest.mark.unit
def test_deterministic_policy_fails_closed_against_gaps_and_conflicts() -> None:
    # 1. Reachable -> AFFECTED
    res_reach = evaluate_vex_policy(_base_discovery(reach_state=ReachabilityState.REACHABLE))
    assert res_reach.decisions[0].decided_status == VEXStatus.AFFECTED
    valid, errs = validate_openvex_document(res_reach.openvex_document)
    assert valid, errs

    # 2. Clean NO_PATH + verified dep AST + complete SBOM -> NOT_AFFECTED
    res_clean = evaluate_vex_policy(
        _base_discovery(
            reach_state=ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET,
            dep_status=DependencySymbolResolutionStatus.VERIFIED_IN_DEPENDENCY_SOURCE,
        )
    )
    assert res_clean.decisions[0].decided_status == VEXStatus.NOT_AFFECTED
    assert (
        res_clean.decisions[0].justification == VEXJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
    )

    # 3. NO_PATH WITHOUT dependency AST verification -> MUST be UNDER_INVESTIGATION
    res_unverified_dep = evaluate_vex_policy(
        _base_discovery(
            reach_state=ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET,
            dep_status=DependencySymbolResolutionStatus.DEPENDENCY_SOURCE_UNAVAILABLE,
        )
    )
    assert res_unverified_dep.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION

    # 4. NO_PATH with INCOMPLETE SBOM -> MUST be UNDER_INVESTIGATION
    res_bad_sbom = evaluate_vex_policy(
        _base_discovery(
            reach_state=ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET,
            sbom_status=SBOMCompletenessStatus.INCOMPLETE,
        )
    )
    assert res_bad_sbom.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION

    # 5. Advisory conflict -> MUST be UNDER_INVESTIGATION
    res_conflict = evaluate_vex_policy(
        _base_discovery(
            reach_state=ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET,
            intel_conflict=True,
        )
    )
    assert res_conflict.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION

    # 6. Dynamic UNRESOLVED / ANALYSIS_INCOMPLETE / MISSING_CANDIDATE_SYMBOLS -> UNDER_INVESTIGATION
    for state in (
        ReachabilityState.UNRESOLVED,
        ReachabilityState.ANALYSIS_INCOMPLETE,
        ReachabilityState.MISSING_CANDIDATE_SYMBOLS,
    ):
        res_u = evaluate_vex_policy(
            _base_discovery(reach_state=state, unresolved=(state == ReachabilityState.UNRESOLVED))
        )
        assert res_u.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION

    # 7. Runtime non-observation alone never triggers NOT_AFFECTED (empty runtime_observations={})
    res_rt_empty = evaluate_vex_policy(
        _base_discovery(
            reach_state=ReachabilityState.UNRESOLVED,
        ),
        runtime_observations={},
    )
    assert res_rt_empty.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION


_NO_PATH = ReachabilityState.NO_PATH_WITHIN_SUPPORTED_SUBSET


@pytest.mark.unit
@pytest.mark.parametrize(
    ("overrides", "expected_fragment"),
    [
        ({"coverage": "partial"}, "coverage"),
        ({"coverage": "unknown"}, "coverage"),
        ({"symbols_declared": 3}, "accounting mismatch"),
        ({"symbols_declared": None}, "accounting mismatch"),
        (
            {
                "cand_source": SymbolSource.AI_ASSISTED_UNVERIFIED,
                "cand_confidence": SymbolConfidence.HIGH,
            },
            "AI-proposed",
        ),
        ({"cand_confidence": SymbolConfidence.MEDIUM}, "below high confidence"),
        ({"include_vuln_intel": False}, "No correlated advisory intelligence"),
        ({"include_intel_report": False}, "not run"),
    ],
)
def test_not_affected_requires_complete_trusted_manifest_and_intel(
    overrides: dict[str, object], expected_fragment: str
) -> None:
    """Regression: all-known-candidates-unreachable must not imply safety (fail closed)."""
    res = evaluate_vex_policy(_base_discovery(reach_state=_NO_PATH, **overrides))  # type: ignore[arg-type]
    decision = res.decisions[0]
    assert decision.decided_status == VEXStatus.UNDER_INVESTIGATION
    assert decision.justification is None
    assert any(expected_fragment in note for note in decision.uncertainty_notes), (
        decision.uncertainty_notes
    )
    assert res.openvex_document.statements[0].status == VEXStatus.UNDER_INVESTIGATION


@pytest.mark.unit
def test_truncated_and_failed_analysis_block_not_affected() -> None:
    for kwargs in ({"truncated": True}, {"files_failed": 1}):
        res = evaluate_vex_policy(_base_discovery(reach_state=_NO_PATH, **kwargs))  # type: ignore[arg-type]
        assert res.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION


@pytest.mark.unit
def test_incomplete_scan_blocks_not_affected() -> None:
    res = evaluate_vex_policy(_base_discovery(reach_state=_NO_PATH, scan_status=ScanStatus.PARTIAL))
    assert res.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION


@pytest.mark.unit
def test_runtime_observation_yields_affected_without_static_path() -> None:
    res = evaluate_vex_policy(
        _base_discovery(reach_state=_NO_PATH),
        runtime_observations={"CVE-2020-14343": ["yaml.load"]},
    )
    assert res.decisions[0].decided_status == VEXStatus.AFFECTED
    assert res.decisions[0].decision_rule == "RULE_03_RUNTIME_OBSERVATION"


@pytest.mark.unit
def test_ai_generated_manifest_entries_are_never_complete() -> None:
    """AI/patch-derived manifests must not be able to unlock not_affected on their own."""
    import inspect

    from packages.core.engines.ai_intelligence import orchestrator
    from packages.core.models.reachability import SymbolPackageTarget, VulnerabilitySymbolEntry

    assert 'coverage="unknown"' in inspect.getsource(orchestrator)
    entry = VulnerabilitySymbolEntry(
        vulnerability_id="CVE-X", package=SymbolPackageTarget(ecosystem="pypi", name="x")
    )
    assert entry.coverage == "unknown"


# ---------------------------------------------------------------- runtime evidence integration
def _runtime(res, observations, coverage=None):
    from packages.core.engines.runtime import RuntimeEvidenceCorrelator

    return RuntimeEvidenceCorrelator(max_observations=3).ingest_observations(
        res, observations, coverage_percent=coverage
    )


def _obs(symbol="yaml.load", **kw):
    from packages.core.models.extensions import RuntimeObservationRecord

    return RuntimeObservationRecord(
        qualified_symbol=symbol, instrumentation_source="test-tracer", **kw
    )


@pytest.mark.unit
@pytest.mark.parametrize("coverage", [None, 0.0, 42.0, 100.0])
def test_runtime_non_observation_never_unlocks_not_affected(coverage) -> None:
    """Static evidence is incomplete (partial manifest); no runtime coverage level may fix that."""
    res, report, rt_map = _runtime(
        _base_discovery(reach_state=_NO_PATH, coverage="partial"), [], coverage
    )
    out = evaluate_vex_policy(res, runtime_observations=rt_map)
    assert out.decisions[0].decided_status == VEXStatus.UNDER_INVESTIGATION
    assert report.matched_vulnerability_ids == []
    assert report.coverage_status == {None: "unknown", 100.0: "reported_complete"}.get(
        coverage, "partial"
    )


@pytest.mark.unit
def test_runtime_observation_with_matching_identity_overrides_static_no_path() -> None:
    res, report, rt_map = _runtime(
        _base_discovery(reach_state=_NO_PATH),
        [_obs(package_name="pyyaml", package_version="5.4.1")],
    )
    out = evaluate_vex_policy(res, runtime_observations=rt_map)
    assert out.decisions[0].decided_status == VEXStatus.AFFECTED
    assert report.identity_unverified_vulnerability_ids == []


@pytest.mark.unit
@pytest.mark.parametrize(
    ("kw", "reason"),
    [
        ({"package_name": "otherlib"}, "package_identity_mismatch"),
        ({"package_name": "PyYAML", "package_version": "6.0.1"}, "package_version_mismatch"),
    ],
)
def test_runtime_observation_identity_mismatch_is_rejected_not_used(kw, reason) -> None:
    base = _base_discovery(reach_state=_NO_PATH)
    expected = evaluate_vex_policy(base).decisions[0].decided_status
    o = _obs(**kw)
    res, report, rt_map = _runtime(base, [o])
    assert rt_map == {}
    assert report.rejected_observations[o.observation_id].startswith(reason)
    # The rejected trace neither confirms the finding nor changes the static verdict.
    assert (
        evaluate_vex_policy(res, runtime_observations=rt_map).decisions[0].decided_status
        == expected
    )


@pytest.mark.unit
def test_runtime_identityless_match_is_flagged_and_collection_is_bounded() -> None:
    res, report, rt_map = _runtime(
        _base_discovery(reach_state=_NO_PATH), [_obs() for _ in range(5)], 100.0
    )
    assert rt_map == {"CVE-2020-14343": ["yaml.load"]}
    assert report.identity_unverified_vulnerability_ids == ["CVE-2020-14343"]
    assert report.observations_received == 5 and len(report.observations) == 3
    assert report.observations_truncated and report.coverage_status == "partial"
