"""Unified report exporters (JSON, Markdown, SARIF v2.1.0)."""

from __future__ import annotations

import json
from pathlib import Path

from taapu.graph import CorrelationGraph
from taapu.models import Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_json(graph: CorrelationGraph) -> str:
    """Serialize CorrelationGraph to formatted JSON."""
    payload = {
        "assets": {k: v.model_dump(mode="json") for k, v in graph.assets.items()},
        "summary": graph.summary_counts(),
        "findings": [f.model_dump(mode="json") for f in graph.findings.values()],
    }
    return json.dumps(payload, indent=2)


def render_markdown(graph: CorrelationGraph) -> str:
    """Render CorrelationGraph as a human-readable Markdown security report."""
    counts = graph.summary_counts()
    lines = [
        "# Taapu Security Audit Report",
        "",
        "## Summary",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    for sev, count in counts.items():
        lines.append(f"| {sev.upper()} | {count} |")

    lines.extend(["", "## Findings", ""])
    if not graph.findings:
        lines.append("_No findings recorded._")
        return "\n".join(lines)

    for f in graph.findings.values():
        lines.append(f"### [{f.severity.value.upper()}] {f.title}")
        lines.append(f"- **Tool:** `{f.tool}` | **Category:** `{f.category}`")
        if f.location:
            lines.append(f"- **Location:** `{f.location}`")
        if f.cve or f.cwe:
            lines.append(f"- **Reference:** {f.cve or f.cwe}")
        if f.description:
            lines.append(f"- **Description:** {f.description}")
        if f.remediation:
            lines.append(f"- **Remediation:** {f.remediation}")
        if f.shirudo_upatch_hint:
            lines.append(f"- **Shirudo Runtime Shield:** {f.shirudo_upatch_hint}")
        lines.append("")
    return "\n".join(lines)


def render_sarif(graph: CorrelationGraph) -> str:
    """Render CorrelationGraph as SARIF v2.1.0 JSON."""
    results = []
    for f in graph.findings.values():
        results.append(
            {
                "ruleId": f.cve or f.cwe or f.title,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.description or f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location or f.asset},
                        }
                    }
                ],
                "properties": {"tool": f.tool, "category": f.category},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "taapu", "version": "0.1.0"}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def write_report(graph: CorrelationGraph, output_path: Path, fmt: str = "markdown") -> Path:
    """Write report in the requested format and return the output Path."""
    renderers = {
        "json": render_json,
        "markdown": render_markdown,
        "md": render_markdown,
        "sarif": render_sarif,
    }
    key = fmt.lower()
    if key not in renderers:
        raise ValueError(f"Unsupported report format '{fmt}'. Choose json, markdown, or sarif.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(renderers[key](graph), encoding="utf-8")
    return output_path
