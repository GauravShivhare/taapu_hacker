"""Base adapter interface and shared subprocess, Docker-health, and severity helpers."""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from functools import lru_cache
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


class AdapterExecutionError(RuntimeError):
    """Raised when a scanner binary or Docker container exits with an error."""


def normalize_severity(raw: str | None) -> Severity:
    """Map tool-specific severity strings to normalized Severity."""
    if not raw:
        return Severity.INFO
    return _SEVERITY_MAP.get(raw.strip().lower(), Severity.INFO)


@lru_cache(maxsize=1)
def is_docker_daemon_running() -> bool:
    """Check whether `docker` is on PATH and the Docker daemon responds."""
    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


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
    allowed_exit_codes: tuple[int, ...] = (0,)

    def supports(self, target: Target) -> bool:
        """Return True if this adapter can scan the given target kind."""
        return target.kind in self.supported_targets

    def resolve_execution_mode(self, policy: PolicyConfig) -> Literal["local", "docker", "unavailable"]:
        """Determine whether to run via local binary or Docker based on PolicyConfig."""
        mode = policy.execution.mode
        has_local = bool(self.binary_name and shutil.which(self.binary_name))
        has_docker = bool(self.docker_image and is_docker_daemon_running())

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
        """Check whether the adapter's local binary or Docker daemon is available."""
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
                detail=f"Docker daemon running for '{self.docker_image}'",
            )
        if self.docker_image and shutil.which("docker") and not is_docker_daemon_running():
            return AdapterStatus(
                name=self.name,
                category=self.category,
                available=False,
                mode="unavailable",
                detail=f"Docker CLI found, but daemon is not running (start Docker Desktop)",
            )
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=False,
            mode="unavailable",
            detail=f"Missing '{self.binary_name}' and Docker fallback",
        )

    def run_command(
        self,
        argv: list[str],
        policy: PolicyConfig,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Validate argv against PolicyConfig, run subprocess, and raise on unexpected exit codes."""
        validate_argv(argv, policy)
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=policy.execution.default_timeout_seconds,
            check=False,
        )
        if proc.returncode not in self.allowed_exit_codes:
            err = (proc.stderr or proc.stdout or "").strip()
            raise AdapterExecutionError(
                f"{self.name} failed with exit code {proc.returncode}: {err[:300]}"
            )
        return proc

    @abstractmethod
    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        """Execute the adapter against target and return normalized findings."""
