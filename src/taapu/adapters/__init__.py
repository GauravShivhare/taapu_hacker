"""Adapter registry and scan profile mappings."""

from __future__ import annotations

from taapu.adapters.ai_eval import AgentSkillAuditAdapter, PyRITEvalAdapter
from taapu.adapters.ai_review import AICodeReviewAdapter
from taapu.adapters.base import SecurityAdapter
from taapu.adapters.code_secrets import (
    ClamAVAdapter,
    SemgrepAdapter,
    TruffleHogAdapter,
    TrivyAdapter,
)
from taapu.adapters.infra_templates import CloudflareAuditAdapter, NucleiAdapter
from taapu.adapters.runtime_shield import ShirudoAdapter

ALL_ADAPTERS: list[SecurityAdapter] = [
    SemgrepAdapter(),
    TruffleHogAdapter(),
    TrivyAdapter(),
    ClamAVAdapter(),
    NucleiAdapter(),
    CloudflareAuditAdapter(),
    AICodeReviewAdapter(),
    PyRITEvalAdapter(),
    AgentSkillAuditAdapter(),
    ShirudoAdapter(),
]

PROFILES: dict[str, list[str]] = {
    "code": ["semgrep", "trufflehog", "trivy", "cloudflare-audit", "shirudo"],
    "secrets": ["trufflehog"],
    "container": ["trivy", "clamav", "shirudo"],
    "infra": ["nuclei", "cloudflare-audit"],
    "ai-review": ["ai-code-review"],
    "ai-eval": ["pyrit-eval", "agent-skill-audit"],
    "shield": ["shirudo", "trivy"],
    "all": [a.name for a in ALL_ADAPTERS],
}


def get_adapters_for_profile(profile: str) -> list[SecurityAdapter]:
    """Return instantiated adapters matching a named scan profile."""
    if profile not in PROFILES:
        valid = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown profile '{profile}'. Valid profiles: {valid}")
    wanted = set(PROFILES[profile])
    return [a for a in ALL_ADAPTERS if a.name in wanted]
