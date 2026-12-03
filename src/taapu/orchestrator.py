"""Scan orchestrator: enforces policy, runs adapters, correlates findings, and logs audits."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from taapu.adapters import get_adapters_for_profile
from taapu.audit import AuditLogger
from taapu.graph import CorrelationGraph
from taapu.models import AuditEvent, Finding, PolicyConfig, Severity, Target
from taapu.policy import PolicyViolationError, validate_target_scope


@dataclass
class ScanResult:
    """Result returned by Orchestrator.run_scan."""

    run_id: str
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

    @staticmethod
    def _correlate_shirudo_shields(target: Target, graph: CorrelationGraph) -> None:
        """Closed-loop follow-up: map high/critical CVEs to Shirudo eBPF upatch shield candidates."""
        cve_findings = [
            f for f in list(graph.findings.values())
            if f.cve and f.severity in (Severity.CRITICAL, Severity.HIGH)
        ]
        if not cve_findings:
            return
        shield_items: list[Finding] = []
        for f in cve_findings:
            shield_items.append(
                Finding(
                    id=f"shield-{uuid.uuid4().hex[:8]}",
                    tool="shirudo-correlator",
                    category="runtime_shield",
                    severity=Severity.INFO,
                    title=f"Shirudo eBPF upatch candidate for {f.cve}",
                    description=(
                        f"High/critical vulnerability {f.cve} ({f.location or f.asset}) "
                        "is eligible for a signed Shirudo eBPF upatch while full patching is staged."
                    ),
                    asset=f.asset,
                    location=f.location,
                    cve=f.cve,
                    remediation="Author or pull a signed OCI upatch via Shirudo and verify TPM attestation.",
                    metadata={"source_finding_id": f.id},
                )
            )
        graph.add_findings(target, "shirudo-correlator", shield_items)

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
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]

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
                detail=f"run_id={run_id}, profile={profile}, dry_run={dry_run}",
            )
        )

        graph = CorrelationGraph()
        graph.register_target(target)
        result = ScanResult(run_id=run_id, target=target, profile=profile, graph=graph, dry_run=dry_run)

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

        if not dry_run:
            self._correlate_shirudo_shields(target, graph)

        return result
