"""Unit tests for Typer CLI commands."""

import pytest

from apps.cli.main import app
from tests.cli_runner import PlainCliRunner

runner = PlainCliRunner()


@pytest.mark.unit
def test_cli_help() -> None:
    """Verify that 'vexreach --help' runs and provides usage instructions."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "AI-Assisted, Kubernetes-Native Vulnerability Intelligence Platform" in result.output
    assert "version" in result.output
    assert "check-config" in result.output
    assert "scan" in result.output
    assert "intelligence" in result.output
    assert "analyze" in result.output
    assert "extract-symbols" in result.output
    assert "attack-paths" in result.output
    assert "vex" in result.output
    assert "risk" in result.output


@pytest.mark.unit
def test_cli_analyze_help() -> None:
    """Verify 'vexreach analyze --help' exposes Python reachability analysis options."""
    result = runner.invoke(app, ["analyze", "--help"])
    assert result.exit_code == 0
    assert "--symbols" in result.output
    assert "--entry-points" in result.output
    assert "--dependency-source" in result.output
    assert "--max-depth" in result.output
    assert "--max-paths" in result.output


@pytest.mark.unit
def test_cli_scan_help() -> None:
    """Verify 'vexreach scan --help' exposes expected discovery and enrichment options."""
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--output" in result.output
    assert "--format" in result.output
    assert "--timeout" in result.output
    assert "--enrich" in result.output
    assert "--refresh-cache" in result.output
    assert "--verbose" in result.output


@pytest.mark.unit
def test_cli_intelligence_help() -> None:
    """Verify 'vexreach intelligence --help' exposes expected assessment inspection options."""
    result = runner.invoke(app, ["intelligence", "--help"])
    assert result.exit_code == 0
    assert "--assessments-dir" in result.output
    assert "--format" in result.output
    assert "--enrich" in result.output
    assert "--refresh-cache" in result.output


@pytest.mark.unit
def test_cli_version() -> None:
    """Verify that 'vexreach version' outputs platform and version information."""
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "VEXReach Version" in result.output
    assert "0.1.0" in result.output


@pytest.mark.unit
def test_cli_check_config() -> None:
    """Verify that 'vexreach check-config' runs and inspects prerequisites."""
    result = runner.invoke(app, ["check-config"])
    assert result.exit_code == 0
    assert "Validating Configuration: VEXReach" in result.output
    assert "Python Runtime" in result.output
