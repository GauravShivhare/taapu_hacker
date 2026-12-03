"""Adapters for Infrastructure & Template Scanning: Nuclei and Cloudflare Security Audit."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from taapu.adapters.base import SecurityAdapter, normalize_severity
from taapu.models import AdapterStatus, Finding, PolicyConfig, Severity, Target, TargetKind


class NucleiAdapter(SecurityAdapter):
    """Authorized template-based vulnerability scanner wrapping Nuclei."""

    name = "nuclei"
    category = "infra_templates"
    supported_targets = (TargetKind.URL,)
    requires_network = True
    binary_name = "nuclei"
    docker_image = "projectdiscovery/nuclei:latest"

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        mode = self.resolve_execution_mode(policy)
        if mode == "unavailable":
            return []
        if mode == "local":
            argv = ["nuclei", "-u", target.raw, "-jsonl", "-silent"]
        else:
            argv = ["docker", "run", "--rm", self.docker_image, "-u", target.raw, "-jsonl", "-silent"]
        proc = self.run_command(argv, policy)
        return self.parse_output(proc.stdout, target.raw)

    @staticmethod
    def parse_output(raw_jsonl: str, asset: str) -> list[Finding]:
        """Parse Nuclei JSONL output into normalized Findings."""
        findings: list[Finding] = []
        for line in raw_jsonl.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            info = item.get("info", {})
            findings.append(
                Finding(
                    id=f"nuclei-{uuid.uuid4().hex[:8]}",
                    tool="nuclei",
                    category="infra_templates",
                    severity=normalize_severity(info.get("severity")),
                    title=info.get("name", item.get("template-id", "nuclei-finding")),
                    description=info.get("description", ""),
                    asset=asset,
                    location=item.get("matched-at", asset),
                    remediation=info.get("remediation", "Apply vendor patch or harden endpoint configuration."),
                )
            )
        return findings


class CloudflareAuditAdapter(SecurityAdapter):
    """Audits Cloudflare Workers / Wrangler configs for security posture issues."""

    name = "cloudflare-audit"
    category = "infra_templates"
    supported_targets = (TargetKind.LOCAL_PATH,)
    requires_network = False

    def check_availability(self, policy: PolicyConfig) -> AdapterStatus:
        return AdapterStatus(
            name=self.name,
            category=self.category,
            available=True,
            mode="python",
            detail="Built-in Wrangler / Cloudflare config security posture auditor",
        )

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        root = Path(target.raw)
        if not root.exists():
            return []
        findings: list[Finding] = []
        for cfg_name in ("wrangler.toml", "wrangler.jsonc", "wrangler.json"):
            cfg = root / cfg_name
            if not cfg.exists():
                continue
            content = cfg.read_text(encoding="utf-8", errors="ignore")
            lowered = content.lower()
            if "vars" in lowered and ("secret" in lowered or "api_key" in lowered or "token" in lowered):
                findings.append(
                    Finding(
                        id=f"cf-{uuid.uuid4().hex[:8]}",
                        tool=self.name,
                        category="infra_templates",
                        severity=Severity.HIGH,
                        title="Potential plaintext secret in Wrangler vars",
                        description=f"{cfg_name} contains secret/token-like keys under vars instead of Wrangler Secrets.",
                        asset=target.raw,
                        location=str(cfg),
                        cwe="CWE-798",
                        remediation="Move sensitive values to `wrangler secret put`.",
                    )
                )
            if "compatibility_date" not in lowered:
                findings.append(
                    Finding(
                        id=f"cf-{uuid.uuid4().hex[:8]}",
                        tool=self.name,
                        category="infra_templates",
                        severity=Severity.LOW,
                        title="Missing compatibility_date in Wrangler configuration",
                        description=f"{cfg_name} does not pin a Cloudflare Workers compatibility_date.",
                        asset=target.raw,
                        location=str(cfg),
                        remediation="Pin `compatibility_date` to a recent verified date.",
                    )
                )
        return findings
