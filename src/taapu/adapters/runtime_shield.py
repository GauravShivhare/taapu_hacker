"""Runtime Shielding adapter inspired by shirudo-dev/shirudo (eBPF upatches & OCI attestation)."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from taapu.adapters.base import SecurityAdapter
from taapu.models import AdapterStatus, Finding, PolicyConfig, Severity, Target, TargetKind


class ShirudoAdapter(SecurityAdapter):
    """Inspects Shirudo eBPF upatch readiness, manifests, and runtime shield posture."""

    name = "shirudo"
    category = "runtime_shield"
    supported_targets = (TargetKind.LOCAL_PATH, TargetKind.CONTAINER_IMAGE)
    requires_network = False
    binary_name = "shirudo"

    def check_availability(self, policy: PolicyConfig) -> AdapterStatus:
        has_cli = shutil.which("shirudo") is not None
        if has_cli:
            return AdapterStatus(
                name=self.name,
                category=self.category,
                available=True,
                mode="local",
                detail="Found local `shirudo` CLI for eBPF upatch verification",
            )
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=True,
            mode="python",
            detail="Built-in Shirudo upatch manifest & shield-readiness auditor (Linux eBPF runtime optional)",
        )

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        if target.kind != TargetKind.LOCAL_PATH:
            return []
        root = Path(target.raw)
        if not root.exists():
            return []

        findings: list[Finding] = []
        upatch_files = list(root.rglob("*upatch*.y*ml")) + list(root.rglob("shirudo*.y*ml"))
        dockerfiles = list(root.rglob("Dockerfile*"))

        if dockerfiles and not upatch_files:
            findings.append(
                Finding(
                    id=f"shirudo-{uuid.uuid4().hex[:8]}",
                    tool=self.name,
                    category="runtime_shield",
                    severity=Severity.INFO,
                    title="No Shirudo eBPF upatch shield manifest found for containerized workload",
                    description=(
                        "Containerized workloads can pair static CVE scanning (Trivy) with signed "
                        "Shirudo eBPF upatches for zero-restart runtime mitigation."
                    ),
                    asset=target.raw,
                    location=str(dockerfiles[0]),
                    remediation="Add a signed Shirudo upatch policy or OCI shield reference in .taapu/shirudo.yaml.",
                )
            )

        for manifest in upatch_files:
            content = manifest.read_text(encoding="utf-8", errors="ignore").lower()
            if "signature" not in content and "tpm" not in content and "oci" not in content:
                findings.append(
                    Finding(
                        id=f"shirudo-{uuid.uuid4().hex[:8]}",
                        tool=self.name,
                        category="runtime_shield",
                        severity=Severity.MEDIUM,
                        title="Shirudo upatch manifest missing cryptographic/OCI verification metadata",
                        description=f"{manifest.name} lacks signed loader, TPM measurement, or OCI digest references.",
                        asset=target.raw,
                        location=str(manifest),
                        remediation="Reference a signed OCI upatch artifact and enable TPM attestation.",
                    )
                )
        return findings
