"""Scan orchestrator: enforces policy, runs adapters, correlates findings, and logs audits."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from taapu.adapters import get_adapters_for_profile
from taapu.audit import AuditLogger
from taapu.graph import CorrelationGraph
from taapu.models import AuditEvent, PolicyConfig, Target
from taapu.policy import PolicyViolationError, validate_target_scope


@dataclass
class ScanResult:
    """Result returned by Orchestrator.run_scan."""

    target: Target
    profile: str
    graph: CorrelationGraph
    adapters_executed: list[str] = field(default_factory=list)
    adapters_skipped: list[str] = field(default_factory=list)
    dry_run: bool = False


class Orchestrator:
    """Closed-loop planner/runner for scope-gated security scans."""

    def __init__(self, policy: PolicyConfig, audit: AuditLogger | None = None) -> None:
        self.policy = policy
        self.audit = audit or AuditLogger()

    def run_scan(
        self,
        raw_target: str,
        profile: str = "code",
        dry_run: bool = False,
        approve_network: bool = False,
        confirm_callback: Callable[[str], bool] | None = None,
        base_dir: Path | None = None,
    ) -> ScanResult:
        """Validate target scope, run eligible adapters, and return correlated results."""
        target = Target.from_raw(raw_target)
        try:
            validate_target_scope(target, self.policy, base_dir=base_dir)
        except PolicyViolationError as exc:
            self.audit.log(
                AuditEvent(
                    event_type="policy_check",
                    target=raw_target,
                    status="denied",
                    detail=str(exc),
                )
            )
            raise

        self.audit.log(
            AuditEvent(
                event_type="policy_check",
                target=raw_target,
                status="allowed",
                detail=f"profile={profile}, dry_run={dry_run}",
            )
        )

        graph = CorrelationGraph()
        graph.register_target(target)
        result = ScanResult(target=target, profile=profile, graph=graph, dry_run=dry_run)

        for adapter in get_adapters_for_profile(profile):
            if not adapter.supports(target):
                result.adapters_skipped.append(f"{adapter.name} (unsupported target kind)")
                continue

            if adapter.requires_network and self.policy.execution.require_confirmation_for_network and not approve_network:
                approved = confirm_callback(adapter.name) if confirm_callback else False
                if not approved:
                    result.adapters_skipped.append(f"{adapter.name} (network confirmation required)")
                    self.audit.log(
                        AuditEvent(
                            event_type="adapter_run",
                            target=raw_target,
                            status="skipped",
                            detail=f"{adapter.name}: network confirmation not granted",
                        )
                    )
                    continue

            if dry_run:
                result.adapters_executed.append(f"{adapter.name} [dry-run]")
                self.audit.log(
                    AuditEvent(
                        event_type="adapter_run",
                        target=raw_target,
                        status="skipped",
                        detail=f"{adapter.name}: dry-run",
                    )
                )
                continue

            try:
                findings = adapter.run(target, self.policy)
                graph.add_findings(target, adapter.name, findings)
                result.adapters_executed.append(adapter.name)
                self.audit.log(
                    AuditEvent(
                        event_type="adapter_run",
                        target=raw_target,
                        status="completed",
                        detail=f"{adapter.name}: {len(findings)} findings",
                    )
                )
            except Exception as exc:
                result.adapters_skipped.append(f"{adapter.name} (error: {exc})")
                self.audit.log(
                    AuditEvent(
                        event_type="adapter_run",
                        target=raw_target,
                        status="failed",
                        detail=f"{adapter.name}: {exc}",
                    )
                )

        return result
