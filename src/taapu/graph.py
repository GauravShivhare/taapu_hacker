"""ARTEX-inspired dual Asset & Finding correlation graph with cross-tool deduplication."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from taapu.models import AssetNode, Finding, Severity, Target


def normalize_location(location: str) -> str:
    """Normalize local and Docker-mounted paths for consistent deduplication."""
    loc = location.replace("\\", "/").strip()
    for prefix in ("/workspace/", "/src/", "./"):
        if loc.startswith(prefix):
            loc = loc[len(prefix):]
    return loc.lower()


def compute_fingerprint(finding: Finding) -> str:
    """Compute a deterministic fingerprint for cross-tool deduplication within a category."""
    key = "|".join([
        finding.asset.replace("\\", "/").lower(),
        normalize_location(finding.location),
        finding.category.lower(),
        (finding.cve or finding.cwe or finding.title).lower(),
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class CorrelationGraph:
    """In-memory and JSON-serializable graph linking Target Assets to deduplicated Findings."""

    def __init__(self) -> None:
        self.assets: dict[str, AssetNode] = {}
        self.findings: dict[str, Finding] = {}
        self._fingerprints: dict[str, str] = {}

    def register_target(self, target: Target) -> AssetNode:
        """Ensure an AssetNode exists for the given target."""
        if target.raw not in self.assets:
            self.assets[target.raw] = AssetNode(asset_id=target.raw, kind=target.kind)
        return self.assets[target.raw]

    def add_findings(self, target: Target, tool_name: str, items: list[Finding]) -> int:
        """Add findings for a target, deduplicating identical issues across tools."""
        node = self.register_target(target)
        if tool_name not in node.tools_run:
            node.tools_run.append(tool_name)

        added = 0
        for item in items:
            fp = compute_fingerprint(item)
            if fp in self._fingerprints:
                existing_id = self._fingerprints[fp]
                existing = self.findings[existing_id]
                sources = set(existing.metadata.get("corroborated_by", [existing.tool]))
                sources.add(item.tool)
                existing.metadata["corroborated_by"] = sorted(sources)
                continue

            self._fingerprints[fp] = item.id
            self.findings[item.id] = item
            node.finding_ids.append(item.id)
            added += 1
        return added

    def summary_counts(self) -> dict[str, int]:
        """Return counts grouped by normalized severity."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings.values():
            counts[finding.severity.value] += 1
        return counts

    def save(self, path: Path) -> None:
        """Persist the correlation graph to JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "assets": {k: v.model_dump(mode="json") for k, v in self.assets.items()},
            "findings": [f.model_dump(mode="json") for f in self.findings.values()],
            "summary": self.summary_counts(),
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> CorrelationGraph:
        """Load a previously saved CorrelationGraph from JSON."""
        payload = json.loads(path.read_text(encoding="utf-8"))
        graph = cls()
        for k, v in payload.get("assets", {}).items():
            graph.assets[k] = AssetNode.model_validate(v)
        for item in payload.get("findings", []):
            finding = Finding.model_validate(item)
            graph.findings[finding.id] = finding
            graph._fingerprints[compute_fingerprint(finding)] = finding.id
        return graph
