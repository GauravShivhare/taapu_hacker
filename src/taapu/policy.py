"""ARTEX-inspired scope, argv-prefix, and HITL confirmation policy engine."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import urlparse

import yaml

from taapu.models import PolicyConfig, Target, TargetKind


class PolicyViolationError(PermissionError):
    """Raised when a target or command violates scope.yaml safety rules."""


def load_policy(policy_path: Path | None = None) -> PolicyConfig:
    """Load PolicyConfig from scope.yaml if present, else return defaults."""
    candidate = policy_path or Path("scope.yaml")
    if not candidate.exists():
        return PolicyConfig()
    data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
    return PolicyConfig.model_validate(data)


def _is_path_denied(resolved: Path, denied_targets: list[str], root: Path) -> str | None:
    """Return matching denied rule if resolved path equals or is inside a denied path."""
    for denied in denied_targets:
        d_str = denied.strip()
        if not d_str or ("://" not in d_str and not any(sep in d_str for sep in ("/", "\\", ":"))):
            continue
        dp = Path(d_str)
        denied_res = dp.resolve() if dp.is_absolute() else (root / dp).resolve()
        if resolved == denied_res or denied_res in resolved.parents:
            return denied
    return None


def validate_target_scope(target: Target, policy: PolicyConfig, base_dir: Path | None = None) -> None:
    """Ensure target is explicitly allowed and not in denied_targets."""
    root = (base_dir or Path.cwd()).resolve()

    if target.kind == TargetKind.LOCAL_PATH:
        target_path = Path(target.raw)
        resolved = target_path.resolve() if target_path.is_absolute() else (root / target_path).resolve()
        denied_match = _is_path_denied(resolved, policy.denied_targets, root)
        if denied_match:
            raise PolicyViolationError(f"Target '{target.raw}' matches denied_targets rule '{denied_match}'.")

        for allowed in policy.allowed_paths:
            allowed_p = Path(allowed)
            allowed_res = allowed_p.resolve() if allowed_p.is_absolute() else (root / allowed_p).resolve()
            if resolved == allowed_res or allowed_res in resolved.parents:
                return
        raise PolicyViolationError(
            f"Local path '{target.raw}' is outside allowed_paths in scope.yaml."
        )

    if target.kind == TargetKind.URL:
        parsed = urlparse(target.raw if "://" in target.raw else f"http://{target.raw}")
        host = (parsed.hostname or "").lower()
        for denied in policy.denied_targets:
            if host and host == denied.strip().lower():
                raise PolicyViolationError(f"Target host '{host}' matches denied_targets rule '{denied}'.")
        for domain in policy.allowed_domains:
            d = domain.lower().lstrip("*.")
            if host == d or host.endswith(f".{d}"):
                return
        raise PolicyViolationError(
            f"URL host '{host}' is not in allowed_domains in scope.yaml."
        )

    if target.kind == TargetKind.CONTAINER_IMAGE:
        for denied in policy.denied_targets:
            if target.raw.lower() == denied.strip().lower():
                raise PolicyViolationError(f"Image '{target.raw}' matches denied_targets rule '{denied}'.")
        for pattern in policy.allowed_images:
            if fnmatch(target.raw.lower(), pattern.lower()):
                return
        raise PolicyViolationError(
            f"Container image '{target.raw}' is not in allowed_images in scope.yaml."
        )

    if target.kind == TargetKind.LLM_ENDPOINT:
        for denied in policy.denied_targets:
            if denied.strip().lower() in target.raw.lower():
                raise PolicyViolationError(f"LLM endpoint '{target.raw}' matches denied_targets rule '{denied}'.")
        for pattern in policy.allowed_llm_endpoints:
            if fnmatch(target.raw.lower(), pattern.lower()):
                return
        raise PolicyViolationError(
            f"LLM endpoint '{target.raw}' is not in allowed_llm_endpoints in scope.yaml."
        )


def validate_argv(argv: list[str], policy: PolicyConfig) -> None:
    """Enforce argv-prefix allowlisting before spawning any subprocess."""
    if not argv:
        raise PolicyViolationError("Empty command argv is not permitted.")
    exe = Path(argv[0]).name.lower().removesuffix(".exe")
    allowed = {p.lower() for p in policy.execution.allowed_argv_prefixes}
    if exe not in allowed:
        raise PolicyViolationError(
            f"Executable '{exe}' is not in execution.allowed_argv_prefixes."
        )
