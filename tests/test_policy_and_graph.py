"""Tests for ARTEX-inspired scope policy, argv allowlisting, and correlation graph."""

from pathlib import Path
import pytest

from taapu.audit import AuditLogger
from taapu.graph import CorrelationGraph
from taapu.models import Finding, PolicyConfig, Severity, Target
from taapu.orchestrator import Orchestrator
from taapu.policy import PolicyViolationError, validate_argv, validate_target_scope


def test_policy_blocks_denied_and_out_of_scope_targets(tmp_path: Path) -> None:
    policy = PolicyConfig(allowed_paths=["."], allowed_domains=["staging.example.internal"])

    validate_target_scope(Target.from_raw("."), policy, base_dir=tmp_path)
    validate_target_scope(Target.from_raw("https://api.staging.example.internal"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("C:\\Windows\\System32"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("https://evil.example.com"), policy, base_dir=tmp_path)


def test_argv_allowlist_blocks_unlisted_executables() -> None:
    policy = PolicyConfig()
    validate_argv(["trivy", "fs", "."], policy)
    with pytest.raises(PolicyViolationError):
        validate_argv(["powershell", "-Command", "whoami"], policy)


def test_correlation_graph_deduplicates_identical_findings() -> None:
    graph = CorrelationGraph()
    target = Target.from_raw(".")
    f1 = Finding(
        id="f-1",
        tool="semgrep",
        category="code_secrets",
        severity=Severity.HIGH,
        title="Hardcoded API key",
        description="Secret found",
        asset=".",
        location="app.py:12",
        cwe="CWE-798",
    )
    f2 = Finding(
        id="f-2",
        tool="trufflehog",
        category="code_secrets",
        severity=Severity.CRITICAL,
        title="Hardcoded API key",
        description="Verified secret",
        asset=".",
        location="app.py:12",
        cwe="CWE-798",
    )
    assert graph.add_findings(target, "semgrep", [f1]) == 1
    assert graph.add_findings(target, "trufflehog", [f2]) == 0
    assert graph.findings["f-1"].metadata["corroborated_by"] == ["semgrep", "trufflehog"]


def test_orchestrator_dry_run_and_audit_log(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    orch = Orchestrator(PolicyConfig(allowed_paths=["."]), audit=audit)
    res = orch.run_scan(".", profile="code", dry_run=True, base_dir=tmp_path)
    assert res.dry_run is True
    assert len(res.adapters_executed) >= 1
    assert (tmp_path / "audit.jsonl").exists()
