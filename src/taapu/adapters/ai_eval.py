"""AI/LLM & Agent Safety Evaluation adapters (Microsoft PyRIT, NVIDIA SkillSpector, BLA)."""

from __future__ import annotations

import importlib.util
import re
import uuid
from pathlib import Path

from taapu.adapters.base import SecurityAdapter
from taapu.models import AdapterStatus, Finding, PolicyConfig, Severity, Target, TargetKind

_RISKY_SKILL_PATTERNS: list[tuple[str, str, Severity, str]] = [
    (
        r"curl\s+[^|]+\|\s*(bash|sh|pwsh)",
        "Remote script pipe-to-shell in agent skill/prompt",
        Severity.HIGH,
        "Avoid piping remote URLs directly into a shell interpreter.",
    ),
    (
        r"(ignore previous instructions|disregard system prompt)",
        "Potential prompt-injection / instruction-override pattern",
        Severity.MEDIUM,
        "Review and sanitize untrusted prompt templates or skill instructions.",
    ),
    (
        r"(chmod\s+777|Invoke-Expression|eval\()",
        "Unsafe execution primitive in agent/skill artifact",
        Severity.MEDIUM,
        "Replace dynamic evaluation or overly permissive file modes with explicit allowlists.",
    ),
]


class PyRITEvalAdapter(SecurityAdapter):
    """Adapter for Microsoft PyRIT defensive LLM robustness & safety evaluation."""

    name = "pyrit-eval"
    category = "ai_eval"
    supported_targets = (TargetKind.LLM_ENDPOINT, TargetKind.LOCAL_PATH)
    requires_network = False

    def check_availability(self, policy: PolicyConfig) -> AdapterStatus:
        has_pyrit = importlib.util.find_spec("pyrit") is not None
        if has_pyrit:
            return AdapterStatus(
                name=self.name,
                category=self.category,
                available=True,
                mode="python",
                detail="Microsoft `pyrit` package installed",
            )
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=False,
            mode="unavailable",
            detail="Optional `pyrit` package not installed (install with `uv pip install pyrit`)",
        )

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        if importlib.util.find_spec("pyrit") is None:
            return []
        return [
            Finding(
                id=f"pyrit-{uuid.uuid4().hex[:8]}",
                tool=self.name,
                category="ai_eval",
                severity=Severity.INFO,
                title="PyRIT evaluation environment ready",
                description=f"PyRIT is installed and ready to run configured safety datasets against {target.raw}.",
                asset=target.raw,
                remediation="Configure a PyRIT orchestrator YAML in .taapu/pyrit.yaml to run targeted safety probes.",
            )
        ]


class AgentSkillAuditAdapter(SecurityAdapter):
    """Static & manifest safety auditor for AI agent skills/prompts (SkillSpector / BLA)."""

    name = "agent-skill-audit"
    category = "ai_eval"
    supported_targets = (TargetKind.LOCAL_PATH,)
    requires_network = False

    def check_availability(self, policy: PolicyConfig) -> AdapterStatus:
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=True,
            mode="python",
            detail="Built-in SkillSpector / BLA-inspired agent & skill safety auditor",
        )

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        root = Path(target.raw)
        if not root.exists():
            return []
        findings: list[Finding] = []
        candidates = [root] if root.is_file() else [
            p for p in root.rglob("*")
            if p.is_file() and (p.name.upper() == "SKILL.MD" or p.suffix.lower() in {".md", ".json", ".yaml", ".yml"})
            and ".taapu" not in p.parts and ".git" not in p.parts
        ]
        for path in candidates[:100]:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern, title, severity, remediation in _RISKY_SKILL_PATTERNS:
                if re.search(pattern, text, re.IGNORECASE):
                    findings.append(
                        Finding(
                            id=f"skillaudit-{uuid.uuid4().hex[:8]}",
                            tool=self.name,
                            category="ai_eval",
                            severity=severity,
                            title=title,
                            description=f"Matched pattern '{pattern}' in {path.name}.",
                            asset=target.raw,
                            location=str(path),
                            cwe="CWE-94",
                            remediation=remediation,
                        )
                    )
        return findings
