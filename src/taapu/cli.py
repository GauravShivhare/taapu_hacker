"""Typer CLI entrypoint for Taapu Security Orchestrator."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from taapu.adapters import ALL_ADAPTERS, PROFILES
from taapu.audit import AuditLogger
from taapu.graph import CorrelationGraph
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
    Path(".taapu/runs").mkdir(parents=True, exist_ok=True)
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
    output: Path | None = typer.Option(None, "--output", "-o", help="Optional custom output report path."),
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

    run_dir = Path(".taapu/runs") / res.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    res.graph.save(run_dir / "graph.json")
    res.graph.save(Path(".taapu/last-graph.json"))

    ext = {"markdown": "md", "md": "md", "json": "json", "sarif": "sarif"}.get(fmt.lower(), "md")
    run_report = run_dir / f"report.{ext}"
    write_report(res.graph, run_report, fmt=fmt)
    out_path = output or Path(f".taapu/last-report.{ext}")
    write_report(res.graph, out_path, fmt=fmt)

    audit.log(
        AuditEvent(
            event_type="report_export",
            target=target,
            status="completed",
            detail=f"run_id={res.run_id}, format={fmt}, path={out_path}",
        )
    )

    console.print(
        f"[green]Scan finished[/green] (run_id: [bold]{res.run_id}[/bold]) | "
        f"Executed: {len(res.adapters_executed)} | Skipped: {len(res.adapters_skipped)}"
    )
    console.print(f"Summary: {res.graph.summary_counts()}")
    console.print(f"Report saved to [cyan]{out_path}[/cyan] (archived at [cyan]{run_report}[/cyan])")


@app.command()
def runs() -> None:
    """List archived scan run IDs in .taapu/runs/."""
    runs_dir = Path(".taapu/runs")
    if not runs_dir.exists():
        console.print("[yellow]No scan runs recorded yet.[/yellow]")
        return
    entries = sorted((p.name for p in runs_dir.iterdir() if p.is_dir()), reverse=True)
    if not entries:
        console.print("[yellow]No scan runs recorded yet.[/yellow]")
        return
    for entry in entries:
        console.print(entry)


@app.command()
def report(
    run_id: str = typer.Argument(..., help="Run ID from `taapu runs` (or 'last' for latest)."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Report format: markdown, json, sarif"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Output file path."),
) -> None:
    """Render a report from an archived scan run in markdown, json, or sarif."""
    graph_path = Path(".taapu/last-graph.json") if run_id == "last" else Path(".taapu/runs") / run_id / "graph.json"
    if not graph_path.exists():
        console.print(f"[red]Run not found:[/red] {graph_path}")
        raise typer.Exit(code=1)
    graph = CorrelationGraph.load(graph_path)
    ext = {"markdown": "md", "md": "md", "json": "json", "sarif": "sarif"}.get(fmt.lower(), "md")
    out_path = output or (graph_path.parent / f"report.{ext}")
    write_report(graph, out_path, fmt=fmt)
    console.print(f"[green]Report exported to[/green] [cyan]{out_path}[/cyan]")
