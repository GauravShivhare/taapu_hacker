"""Tests for ARTEX-inspired scope policy, argv allowlisting, and correlation graph."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from taapu.adapters.base import AdapterExecutionError, SecurityAdapter
from taapu.audit import AuditLogger
from taapu.graph import CorrelationGraph
from taapu.models import Finding, PolicyConfig, Severity, Target, TargetKind
from taapu.orchestrator import Orchestrator
from taapu.policy import PolicyViolationError, validate_argv, validate_target_scope


def test_policy_blocks_denied_and_out_of_scope_targets(tmp_path: Path) -> None:
    my_etc = tmp_path / "my_etc_app"
    my_etc.mkdir()
    policy = PolicyConfig(
        allowed_paths=[".", str(my_etc)],
        allowed_domains=["staging.example.internal"],
        allowed_images=["ghcr.io/my-org/*"],
        allowed_llm_endpoints=["ollama://localhost:11434/*"],
    )

    validate_target_scope(Target.from_raw("."), policy, base_dir=tmp_path)
    # Canonical denied_targets must not false-positive on folder names containing 'etc'
    validate_target_scope(Target.from_raw(str(my_etc)), policy, base_dir=tmp_path)
    validate_target_scope(Target.from_raw("https://api.staging.example.internal"), policy, base_dir=tmp_path)
    validate_target_scope(Target.from_raw("ghcr.io/my-org/api:1.0"), policy, base_dir=tmp_path)
    validate_target_scope(Target.from_raw("ollama://localhost:11434/llama3"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("C:\\Windows\\System32"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("https://evil.example.com"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("alpine:latest"), policy, base_dir=tmp_path)

    with pytest.raises(PolicyViolationError):
        validate_target_scope(Target.from_raw("openai://api.openai.com/v1"), policy, base_dir=tmp_path)


def test_target_from_raw_host_port_classification() -> None:
    t = Target.from_raw("localhost:8080")
    assert t.kind == TargetKind.URL


def test_argv_allowlist_blocks_unlisted_executables() -> None:
    policy = PolicyConfig()
    validate_argv(["trivy", "fs", "."], policy)
    with pytest.raises(PolicyViolationError):
        validate_argv(["powershell", "-Command", "whoami"], policy)


def test_run_command_raises_on_unexpected_exit_code() -> None:
    class DummyAdapter(SecurityAdapter):
        name = "dummy"
        category = "code_secrets"

        def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
            return []

    adapter = DummyAdapter()
    fake_proc = MagicMock(returncode=125, stderr="docker daemon not running", stdout="")
    with patch("taapu.adapters.base.subprocess.run", return_value=fake_proc):
        with pytest.raises(AdapterExecutionError, match="exit code 125"):
            adapter.run_command(["docker", "run", "alpine"], PolicyConfig())


def test_correlation_graph_deduplicates_docker_and_local_paths(tmp_path: Path) -> None:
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
        location="src/app.py:12",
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
        location="/workspace/src/app.py:12",
        cwe="CWE-798",
    )
    assert graph.add_findings(target, "semgrep", [f1]) == 1
    assert graph.add_findings(target, "trufflehog", [f2]) == 0
    assert graph.findings["f-1"].metadata["corroborated_by"] == ["semgrep", "trufflehog"]

    saved = tmp_path / "graph.json"
    graph.save(saved)
    loaded = CorrelationGraph.load(saved)
    assert "f-1" in loaded.findings


def test_orchestrator_dry_run_and_closed_loop_shirudo_correlation(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    orch = Orchestrator(PolicyConfig(allowed_paths=["."]), audit=audit)
    res = orch.run_scan(".", profile="code", dry_run=True, base_dir=tmp_path)
    assert res.dry_run is True
    assert res.run_id
    assert len(res.adapters_executed) >= 1
    assert (tmp_path / "audit.jsonl").exists()

    # Verify closed-loop CVE -> Shirudo correlation helper
    t = Target.from_raw(".")
    res.graph.add_findings(
        t,
        "trivy",
        [
            Finding(
                id="trivy-1",
                tool="trivy",
                category="code_secrets",
                severity=Severity.HIGH,
                title="CVE-2024-9999 in demo",
                description="High CVE",
                asset=".",
                cve="CVE-2024-9999",
            )
        ],
    )
    orch._correlate_shirudo_shields(t, res.graph)
    assert any(f.tool == "shirudo-correlator" for f in res.graph.findings.values())
