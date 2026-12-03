"""Base adapter interface and shared subprocess/severity helpers."""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Literal

from taapu.models import AdapterStatus, Finding, PolicyConfig, Severity, Target, TargetKind
from taapu.policy import validate_argv

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "error": Severity.HIGH,
    "high": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "note": Severity.INFO,
}


def normalize_severity(raw: str | None) -> Severity:
    """Map tool-specific severity strings to normalized Severity."""
    if not raw:
        return Severity.INFO
    return _SEVERITY_MAP.get(raw.strip().lower(), Severity.INFO)


class SecurityAdapter(ABC):
    """Unified interface for all consolidated security and shield adapters."""

    name: str
    category: Literal[
        "code_secrets",
        "infra_templates",
        "ai_review",
        "ai_eval",
        "runtime_shield",
    ]
    supported_targets: tuple[TargetKind, ...] = (TargetKind.LOCAL_PATH,)
    requires_network: bool = False
    binary_name: str | None = None
    docker_image: str | None = None

    def supports(self, target: Target) -> bool:
        """Return True if this adapter can scan the given target kind."""
        return target.kind in self.supported_targets

    def resolve_execution_mode(self, policy: PolicyConfig) -> Literal["local", "docker", "unavailable"]:
        """Determine whether to run via local binary or Docker based on PolicyConfig."""
        mode = policy.execution.mode
        has_local = bool(self.binary_name and shutil.which(self.binary_name))
        has_docker = bool(self.docker_image and shutil.which("docker"))

        if mode == "local":
            return "local" if has_local else "unavailable"
        if mode == "docker":
            return "docker" if has_docker else "unavailable"
        if has_local:
            return "local"
        if has_docker:
            return "docker"
        return "unavailable"

    def check_availability(self, policy: PolicyConfig) -> AdapterStatus:
        """Check whether the adapter's local binary or Docker image is available."""
        resolved = self.resolve_execution_mode(policy)
        if resolved == "local":
            return AdapterStatus(
                name=self.name,
                category=self.category,
                available=True,
                mode="local",
                detail=f"Found local binary '{self.binary_name}'",
            )
        if resolved == "docker":
            return AdapterStatus(
                name=self.name,
                category=self.category,
                available=True,
                mode="docker",
                detail=f"Docker available for '{self.docker_image}'",
            )
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=False,
            mode="unavailable",
            detail=f"Missing '{self.binary_name}' and Docker fallback",
        )

    def run_command(self, argv: list[str], policy: PolicyConfig, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        """Validate argv against PolicyConfig and run subprocess with timeout."""
        validate_argv(argv, policy)
        return subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=policy.execution.default_timeout_seconds,
            check=False,
        )

    @abstractmethod
    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        """Execute the adapter against target and return normalized findings."""
