"""Typer CLI entrypoint for Taapu Security Orchestrator."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from taapu.adapters import ALL_ADAPTERS, PROFILES
from taapu.audit import AuditLogger
from taapu.models import AuditEvent
from taapu.orchestrator import Orchestrator
from taapu.policy import PolicyViolationError, load_policy
from taapu.reporters import write_report

app = typer.Typer(help="Taapu: Unified defensive security auditing & shield orchestrator.")
console = Console()


@app.command()
def init(force: bool = typer.Option(False, "--force", help="Overwrite existing scope.yaml")) -> None:
    """Initialize scope.yaml and .taapu/ workspace directory."""
    scope_path = Path("scope.yaml")
    example = Path("scope.example.yaml")
    Path(".taapu").mkdir(exist_ok=True)
    if scope_path.exists() and not force:
        console.print("[yellow]scope.yaml already exists (use --force to overwrite).[/yellow]")
    elif example.exists():
        scope_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        console.print("[green]Created scope.yaml from scope.example.yaml.[/green]")
    else:
        scope_path.write_text("allowed_paths:\n  - '.'\n", encoding="utf-8")
        console.print("[green]Created default scope.yaml.[/green]")


@app.command()
def doctor() -> None:
    """Check availability of all consolidated security & shield adapters."""
    policy = load_policy()
    table = Table(title="Taapu Adapter & Tool Availability")
    table.add_column("Adapter", style="cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Mode")
    table.add_column("Status")
    table.add_column("Detail")

    for adapter in ALL_ADAPTERS:
        st = adapter.check_availability(policy)
        badge = "[green]READY[/green]" if st.available else "[yellow]MISSING[/yellow]"
        table.add_row(st.name, st.category, st.mode, badge, st.detail)
    console.print(table)


@app.command()
def scan(
    target: str = typer.Argument(".", help="Local path, URL, container image, or LLM endpoint."),
    profile: str = typer.Option("code", "--profile", "-p", help=f"Scan profile: {', '.join(sorted(PROFILES))}"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate scope and plan without executing tools."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Auto-approve networked adapters (for authorized targets)."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Report format: markdown, json, sarif"),
    output: Path = typer.Option(Path(".taapu/last-report.md"), "--output", "-o", help="Output report path."),
) -> None:
    """Run a scope-gated security scan using the selected profile."""
    policy = load_policy()
    audit = AuditLogger()
    orch = Orchestrator(policy=policy, audit=audit)

    def _confirm(adapter_name: str) -> bool:
        return typer.confirm(f"Adapter '{adapter_name}' requires network access to '{target}'. Proceed?")

    try:
        res = orch.run_scan(
            raw_target=target,
            profile=profile,
            dry_run=dry_run,
            approve_network=yes,
            confirm_callback=_confirm,
        )
    except PolicyViolationError as exc:
        console.print(f"[red]Policy Blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    res.graph.save(Path(".taapu/last-graph.json"))
    write_report(res.graph, output, fmt=fmt)
    audit.log(
        AuditEvent(
            event_type="report_export",
            target=target,
            status="completed",
            detail=f"format={fmt}, path={output}",
        )
    )

    console.print(f"[green]Scan finished[/green] | Executed: {len(res.adapters_executed)} | Skipped: {len(res.adapters_skipped)}")
    console.print(f"Summary: {res.graph.summary_counts()}")
    console.print(f"Report saved to [cyan]{output}[/cyan]")
