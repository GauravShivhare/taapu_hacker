"""AI/LLM & Agent Safety Evaluation adapters (Microsoft PyRIT, NVIDIA SkillSpector, BLA)."""

from __future__ import annotations

import importlib.util
import json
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
    (
        r"npx\s+-y\s+(?!@?[\w.-]+/[\w.-]+@\d|[\w.-]+@\d)",
        "Unpinned `npx -y` package execution in MCP/agent config",
        Severity.MEDIUM,
        "Pin an exact package version when invoking MCP servers via `npx -y`.",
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
        cfg = Path(".taapu/pyrit.yaml")
        if not cfg.exists():
            return [
                Finding(
                    id=f"pyrit-{uuid.uuid4().hex[:8]}",
                    tool=self.name,
                    category="ai_eval",
                    severity=Severity.INFO,
                    title="PyRIT installed but no .taapu/pyrit.yaml dataset config found",
                    description=f"Create .taapu/pyrit.yaml to run automated safety probes against {target.raw}.",
                    asset=target.raw,
                    remediation="Define target endpoint and PyRIT safety datasets in .taapu/pyrit.yaml.",
                )
            ]
        return [
            Finding(
                id=f"pyrit-{uuid.uuid4().hex[:8]}",
                tool=self.name,
                category="ai_eval",
                severity=Severity.INFO,
                title="PyRIT evaluation config detected",
                description=f"Loaded .taapu/pyrit.yaml for target {target.raw}.",
                asset=target.raw,
                location=str(cfg),
            )
        ]


class AgentSkillAuditAdapter(SecurityAdapter):
    """Static & MCP-schema safety auditor for AI agent skills/prompts (SkillSpector / BLA)."""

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
            detail="Built-in SkillSpector / BLA-inspired agent, skill & MCP safety auditor",
        )

    @staticmethod
    def _audit_mcp_json(path: Path, text: str, asset: str) -> list[Finding]:
        """Inspect MCP server JSON configs for overly broad permissions or risky commands."""
        findings: list[Finding] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return findings
        if not isinstance(data, dict):
            return findings
        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            return findings
        for srv_name, srv_cfg in servers.items():
            if not isinstance(srv_cfg, dict):
                continue
            cmd = str(srv_cfg.get("command", "")).lower()
            args_str = " ".join(str(a) for a in srv_cfg.get("args", [])).lower()
            if cmd in {"bash", "sh", "powershell", "pwsh", "cmd"} or "--allow-all" in args_str:
                findings.append(
                    Finding(
                        id=f"skillaudit-{uuid.uuid4().hex[:8]}",
                        tool="agent-skill-audit",
                        category="ai_eval",
                        severity=Severity.HIGH,
                        title=f"Unrestricted shell/flag in MCP server '{srv_name}'",
                        description=f"MCP server '{srv_name}' invokes '{cmd}' with broad execution privileges.",
                        asset=asset,
                        location=str(path),
                        cwe="CWE-250",
                        remediation="Restrict MCP server to a dedicated, least-privilege executable.",
                    )
                )
        return findings

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        root = Path(target.raw)
        if not root.exists():
            return []
        findings: list[Finding] = []
        candidates = [root] if root.is_file() else [
            p for p in root.rglob("*")
            if p.is_file() and (p.name.upper() == "SKILL.MD" or p.suffix.lower() in {".md", ".json", ".yaml", ".yml"})
            and ".taapu" not in p.parts and ".git" not in p.parts and ".venv" not in p.parts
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
            if path.suffix.lower() == ".json":
                findings.extend(self._audit_mcp_json(path, text, target.raw))
        return findings
