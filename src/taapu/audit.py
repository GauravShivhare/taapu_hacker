"""Immutable JSONL audit trail for policy decisions, adapter runs, and exports."""

from __future__ import annotations

from pathlib import Path

from taapu.models import AuditEvent


class AuditLogger:
    """Appends structured AuditEvent records to .taapu/audit.jsonl."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or Path(".taapu/audit.jsonl")

    def log(self, event: AuditEvent) -> None:
        """Append a single AuditEvent line."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(event.model_dump_json() + "\n")
