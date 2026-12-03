"""Core data models for targets, policy, normalized findings, graph nodes, and audit events."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

_HOST_PORT_RE = re.compile(r"^[^/\\]+:\d+$")


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TargetKind(str, Enum):
    """Supported target types for defensive auditing."""

    LOCAL_PATH = "local_path"
    URL = "url"
    CONTAINER_IMAGE = "container_image"
    LLM_ENDPOINT = "llm_endpoint"


class Target(BaseModel):
    """Represents a scan target and its classified kind."""

    raw: str
    kind: TargetKind

    @classmethod
    def from_raw(cls, raw: str) -> Target:
        """Infer TargetKind from a raw target string."""
        lowered = raw.lower().strip()
        if lowered.startswith(("http://", "https://")) or _HOST_PORT_RE.match(lowered):
            return cls(raw=raw, kind=TargetKind.URL)
        if lowered.startswith(("llm://", "openai://", "ollama://")):
            return cls(raw=raw, kind=TargetKind.LLM_ENDPOINT)
        if ":" in raw and not Path(raw).drive and not raw.startswith(("/", "\\", ".")):
            return cls(raw=raw, kind=TargetKind.CONTAINER_IMAGE)
        return cls(raw=raw, kind=TargetKind.LOCAL_PATH)


class ExecutionPolicy(BaseModel):
    """Runtime execution constraints and argv allowlist."""

    mode: Literal["auto", "local", "docker"] = "auto"
    require_confirmation_for_network: bool = True
    default_timeout_seconds: int = 120
    max_files_for_ai_review: int = 25
    max_ai_prompt_chars: int = 24000
    allowed_argv_prefixes: list[str] = Field(
        default_factory=lambda: [
            "semgrep",
            "trufflehog",
            "trivy",
            "clamscan",
            "nuclei",
            "wrangler",
            "shirudo",
            "docker",
        ]
    )


class PolicyConfig(BaseModel):
    """ARTEX-inspired scope and safety policy configuration."""

    allowed_paths: list[str] = Field(default_factory=lambda: ["."])
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_images: list[str] = Field(default_factory=list)
    allowed_llm_endpoints: list[str] = Field(default_factory=list)
    denied_targets: list[str] = Field(
        default_factory=lambda: ["C:\\Windows", "/etc", "/usr", "169.254.169.254"]
    )
    execution: ExecutionPolicy = Field(default_factory=ExecutionPolicy)


class AdapterStatus(BaseModel):
    """Availability status returned by an adapter's doctor check."""

    name: str
    category: str
    available: bool
    mode: Literal["local", "docker", "python", "api", "unavailable"]
    detail: str = ""


class Finding(BaseModel):
    """Normalized SARIF-compatible security finding."""

    id: str
    tool: str
    category: Literal[
        "code_secrets",
        "infra_templates",
        "ai_review",
        "ai_eval",
        "runtime_shield",
    ]
    severity: Severity
    title: str
    description: str
    asset: str
    location: str = ""
    cwe: str | None = None
    cve: str | None = None
    evidence: str = ""
    remediation: str = ""
    shirudo_upatch_hint: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AssetNode(BaseModel):
    """Node in the ARTEX-inspired Asset-Finding correlation graph."""

    asset_id: str
    kind: TargetKind
    finding_ids: list[str] = Field(default_factory=list)
    tools_run: list[str] = Field(default_factory=list)


class AuditEvent(BaseModel):
    """Immutable audit log entry written to .taapu/audit.jsonl."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: Literal["policy_check", "adapter_run", "report_export"]
    actor: str = "cli"
    target: str
    status: Literal["allowed", "denied", "completed", "failed", "skipped"]
    detail: str = ""
