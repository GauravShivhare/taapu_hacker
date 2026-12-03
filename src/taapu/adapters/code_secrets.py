"""Adapters for Code, Secrets, Containers, and Malware: Semgrep, TruffleHog, Trivy, ClamAV."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from taapu.adapters.base import SecurityAdapter, normalize_severity
from taapu.models import Finding, PolicyConfig, Severity, Target, TargetKind


class SemgrepAdapter(SecurityAdapter):
    """SAST adapter wrapping Semgrep."""

    name = "semgrep"
    category = "code_secrets"
    supported_targets = (TargetKind.LOCAL_PATH,)
    binary_name = "semgrep"
    docker_image = "semgrep/semgrep:latest"
    allowed_exit_codes = (0, 1)

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        mode = self.resolve_execution_mode(policy)
        if mode == "unavailable":
            return []
        if mode == "local":
            argv = ["semgrep", "scan", "--config", "auto", "--json", "--quiet", target.raw]
        else:
            src = str(Path(target.raw).resolve())
            argv = ["docker", "run", "--rm", "-v", f"{src}:/src:ro", self.docker_image, "semgrep", "scan", "--config", "auto", "--json", "--quiet", "/src"]
        proc = self.run_command(argv, policy)
        return self.parse_output(proc.stdout, target.raw)

    @staticmethod
    def parse_output(raw_json: str, asset: str) -> list[Finding]:
        """Parse Semgrep JSON output into normalized Findings."""
        if not raw_json.strip():
            return []
        data = json.loads(raw_json)
        findings: list[Finding] = []
        for item in data.get("results", []):
            extra = item.get("extra", {})
            meta = extra.get("metadata", {})
            cwe_list = meta.get("cwe") or []
            cwe = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else None
            path = item.get("path", "")
            line = item.get("start", {}).get("line", 0)
            findings.append(
                Finding(
                    id=f"semgrep-{uuid.uuid4().hex[:8]}",
                    tool="semgrep",
                    category="code_secrets",
                    severity=normalize_severity(extra.get("severity")),
                    title=item.get("check_id", "semgrep-finding"),
                    description=extra.get("message", ""),
                    asset=asset,
                    location=f"{path}:{line}" if path else "",
                    cwe=str(cwe) if cwe else None,
                    evidence=extra.get("lines", ""),
                    remediation=meta.get("fix", "Review flagged code pattern and apply secure coding fix."),
                )
            )
        return findings


class TruffleHogAdapter(SecurityAdapter):
    """Secret detection adapter wrapping TruffleHog."""

    name = "trufflehog"
    category = "code_secrets"
    supported_targets = (TargetKind.LOCAL_PATH,)
    binary_name = "trufflehog"
    docker_image = "trufflesecurity/trufflehog:latest"

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        mode = self.resolve_execution_mode(policy)
        if mode == "unavailable":
            return []
        if mode == "local":
            argv = ["trufflehog", "filesystem", "--json", target.raw]
        else:
            src = str(Path(target.raw).resolve())
            argv = ["docker", "run", "--rm", "-v", f"{src}:/workspace:ro", self.docker_image, "filesystem", "--json", "/workspace"]
        proc = self.run_command(argv, policy)
        return self.parse_output(proc.stdout, target.raw)

    @staticmethod
    def parse_output(raw_ndjson: str, asset: str) -> list[Finding]:
        """Parse TruffleHog newline-delimited JSON output into normalized Findings."""
        findings: list[Finding] = []
        for line in raw_ndjson.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            detector = item.get("DetectorName", "Secret")
            verified = bool(item.get("Verified", False))
            fs_meta = item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
            file_path = fs_meta.get("file", "")
            line_no = fs_meta.get("line", 0)
            findings.append(
                Finding(
                    id=f"trufflehog-{uuid.uuid4().hex[:8]}",
                    tool="trufflehog",
                    category="code_secrets",
                    severity=Severity.CRITICAL if verified else Severity.HIGH,
                    title=f"Exposed {detector} credential" + (" (Verified)" if verified else ""),
                    description=f"TruffleHog detected a potential {detector} secret.",
                    asset=asset,
                    location=f"{file_path}:{line_no}" if file_path else "",
                    cwe="CWE-798",
                    evidence="[REDACTED]",
                    remediation="Revoke/rotate the exposed credential immediately and move secrets to a vault.",
                )
            )
        return findings


class TrivyAdapter(SecurityAdapter):
    """SCA, IaC, and container vulnerability adapter wrapping Trivy."""

    name = "trivy"
    category = "code_secrets"
    supported_targets = (TargetKind.LOCAL_PATH, TargetKind.CONTAINER_IMAGE)
    binary_name = "trivy"
    docker_image = "aquasec/trivy:latest"

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        mode = self.resolve_execution_mode(policy)
        if mode == "unavailable":
            return []
        subcmd = "image" if target.kind == TargetKind.CONTAINER_IMAGE else "fs"
        if mode == "local":
            argv = ["trivy", subcmd, "--format", "json", "--quiet", target.raw]
        else:
            if subcmd == "fs":
                src = str(Path(target.raw).resolve())
                argv = ["docker", "run", "--rm", "-v", f"{src}:/workspace:ro", self.docker_image, "fs", "--format", "json", "--quiet", "/workspace"]
            else:
                argv = ["docker", "run", "--rm", self.docker_image, "image", "--format", "json", "--quiet", target.raw]
        proc = self.run_command(argv, policy)
        return self.parse_output(proc.stdout, target.raw)

    @staticmethod
    def parse_output(raw_json: str, asset: str) -> list[Finding]:
        """Parse Trivy JSON output into normalized Findings."""
        if not raw_json.strip():
            return []
        data = json.loads(raw_json)
        findings: list[Finding] = []
        for result in data.get("Results", []):
            target_file = result.get("Target", "")
            for vuln in result.get("Vulnerabilities") or []:
                cve = vuln.get("VulnerabilityID", "")
                pkg = vuln.get("PkgName", "")
                fixed = vuln.get("FixedVersion", "")
                findings.append(
                    Finding(
                        id=f"trivy-{uuid.uuid4().hex[:8]}",
                        tool="trivy",
                        category="code_secrets",
                        severity=normalize_severity(vuln.get("Severity")),
                        title=f"{cve} in {pkg}" if cve else f"Vulnerability in {pkg}",
                        description=vuln.get("Title") or vuln.get("Description", ""),
                        asset=asset,
                        location=target_file,
                        cve=cve or None,
                        remediation=f"Upgrade {pkg} to {fixed}." if fixed else f"Review mitigation for {cve}.",
                        shirudo_upatch_hint=f"Candidate for Shirudo eBPF upatch if {cve} affects a live Linux workload." if cve else None,
                    )
                )
        return findings


class ClamAVAdapter(SecurityAdapter):
    """Malware & signature scanning adapter wrapping ClamAV (clamscan)."""

    name = "clamav"
    category = "code_secrets"
    supported_targets = (TargetKind.LOCAL_PATH,)
    binary_name = "clamscan"
    docker_image = "clamav/clamav:latest"
    allowed_exit_codes = (0, 1)

    def run(self, target: Target, policy: PolicyConfig) -> list[Finding]:
        mode = self.resolve_execution_mode(policy)
        if mode == "unavailable":
            return []
        if mode == "local":
            argv = ["clamscan", "-r", "--infected", "--no-summary", target.raw]
        else:
            src = str(Path(target.raw).resolve())
            argv = ["docker", "run", "--rm", "-v", f"{src}:/workspace:ro", self.docker_image, "clamscan", "-r", "--infected", "--no-summary", "/workspace"]
        proc = self.run_command(argv, policy)
        return self.parse_output(proc.stdout, target.raw)

    @staticmethod
    def parse_output(raw_text: str, asset: str) -> list[Finding]:
        """Parse clamscan `--infected --no-summary` output lines."""
        findings: list[Finding] = []
        for line in raw_text.splitlines():
            if line.endswith("FOUND"):
                path_part, _, sig_part = line.rpartition(":")
                sig = sig_part.replace("FOUND", "").strip()
                findings.append(
                    Finding(
                        id=f"clamav-{uuid.uuid4().hex[:8]}",
                        tool="clamav",
                        category="code_secrets",
                        severity=Severity.CRITICAL,
                        title=f"Malware signature detected: {sig}",
                        description=f"ClamAV matched signature '{sig}'.",
                        asset=asset,
                        location=path_part.strip(),
                        cwe="CWE-506",
                        remediation="Quarantine or remove the infected file and investigate origin.",
                    )
                )
        return findings
