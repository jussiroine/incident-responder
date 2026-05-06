"""Command-line entry point.

Usage:
    incident-responder run --source local --incident impossible_travel
    incident-responder run --source local                 # all sample incidents
    incident-responder run --source defender --since 1h   # live Defender XDR
    incident-responder list-samples
    incident-responder reset-mocks
    incident-responder show-state
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.json import JSON
from rich.panel import Panel
from rich.prompt import Confirm
from rich.rule import Rule
from rich.syntax import Syntax
from rich.table import Table

from incident_responder.agent import build_agent, render_incident_for_agent
from incident_responder.config import Config
from incident_responder.mocks import MOCK_TENANT
from incident_responder.sources import (
    DefenderXdrIncidentSource,
    LocalFileIncidentSource,
)
from incident_responder.tools.audit import AuditLog
from incident_responder.tools.respond import ApprovalGate, build_response_tools


app = typer.Typer(
    add_completion=False,
    help="AI-driven security incident response demo (Microsoft Agent Framework).",
    rich_markup_mode="rich",
)
console = Console()


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------


def _samples_dir() -> Path:
    """Locate the bundled samples/ directory regardless of CWD."""
    here = Path(__file__).resolve()
    # repo layout: <repo>/src/incident_responder/cli.py + <repo>/samples
    candidate = here.parents[2] / "samples"
    if candidate.exists():
        return candidate
    # fallback: cwd
    return Path.cwd() / "samples"


def _parse_since(value: str) -> timedelta:
    value = value.strip().lower()
    if value.endswith("h"):
        return timedelta(hours=int(value[:-1]))
    if value.endswith("m"):
        return timedelta(minutes=int(value[:-1]))
    if value.endswith("d"):
        return timedelta(days=int(value[:-1]))
    raise typer.BadParameter("Use formats like '1h', '30m', '7d'.")


def _interactive_approval(action: str, args: dict, rationale: str) -> bool:
    """Rich-driven approval prompt — the moment of truth in every demo."""
    console.print()
    panel = Panel.fit(
        f"[bold yellow]ACTION PROPOSED[/]: [bold]{action}[/]\n\n"
        f"[dim]Arguments:[/]\n{_format_args(args)}\n\n"
        f"[dim]Agent rationale:[/]\n[italic]{rationale}[/]",
        border_style="yellow",
        title="[bold]Human-in-the-loop approval[/]",
    )
    console.print(panel)
    return Confirm.ask(
        "[bold]Approve?[/]",
        default=False,
        console=console,
    )


def _format_args(args: dict) -> str:
    return "\n".join(f"  {k} = {v!r}" for k, v in args.items())


def _print_incident(incident: dict) -> None:
    title = incident.get("title", "Untitled incident")
    severity = incident.get("severity", "?").upper()
    inc_id = incident.get("id", "?")
    severity_colour = {
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFORMATIONAL": "dim",
    }.get(severity, "white")
    console.print(
        Panel.fit(
            f"[bold]{title}[/]\n"
            f"id: [dim]{inc_id}[/]   "
            f"severity: [{severity_colour}]{severity}[/]   "
            f"category: [dim]{incident.get('category', '?')}[/]",
            border_style=severity_colour,
            title="[bold]Incident[/]",
        )
    )
    if "description" in incident and incident["description"]:
        console.print(f"  [dim]{incident['description']}[/]")
    if incident.get("evidence"):
        ev_table = Table(
            title="Evidence",
            show_header=True,
            header_style="bold",
            border_style="dim",
        )
        ev_table.add_column("Type")
        ev_table.add_column("Identifier")
        ev_table.add_column("Detail")
        for item in incident["evidence"]:
            ev_table.add_row(
                str(item.get("type", "?")),
                str(
                    item.get("user_principal_name")
                    or item.get("device_id")
                    or item.get("grant_id")
                    or item.get("identifier")
                    or "—"
                ),
                str(item.get("detail", "")),
            )
        console.print(ev_table)


# ----------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------


@app.command("run")
def run_command(
    source: str = typer.Option(
        "local",
        "--source",
        "-s",
        help="Incident source: 'local' or 'defender'.",
    ),
    incident: Optional[str] = typer.Option(
        None,
        "--incident",
        "-i",
        help="For --source local: name of a sample (e.g. 'impossible_travel'). Omit to run all.",
    ),
    since: str = typer.Option(
        "24h",
        "--since",
        help="For --source defender: how far back to look (e.g. '1h', '24h', '7d').",
    ),
    samples_path: Optional[Path] = typer.Option(
        None,
        "--samples-path",
        help="Override bundled samples directory.",
    ),
) -> None:
    """Pull incidents and let the agent triage + propose responses."""
    cfg = Config.load()

    if source == "local":
        directory = samples_path or _samples_dir()
        src = LocalFileIncidentSource(directory=directory, name=incident)
    elif source == "defender":
        src = DefenderXdrIncidentSource(
            tenant_id=cfg.defender_tenant_id or "",
            client_id=cfg.defender_client_id or "",
            client_secret=cfg.defender_client_secret or "",
            since=_parse_since(since),
        )
    else:
        raise typer.BadParameter("source must be 'local' or 'defender'")

    incidents = src.fetch()
    if not incidents:
        console.print("[yellow]No incidents to process.[/]")
        raise typer.Exit(0)

    asyncio.run(_process_incidents(cfg, incidents))


async def _process_incidents(cfg: Config, incidents: list[dict]) -> None:
    audit = AuditLog(audit_dir=cfg.audit_dir)
    gate = ApprovalGate(prompt=_interactive_approval, auto_approve=cfg.auto_approve)
    response_tools = build_response_tools(audit, gate)
    agent = build_agent(cfg, response_tools)

    console.print(
        Panel.fit(
            f"[bold]Incident Responder[/] — [dim]MAF demo[/]\n"
            f"provider: [cyan]{cfg.provider}[/]   "
            f"audit log: [dim]{audit.path}[/]\n"
            f"incidents queued: [bold]{len(incidents)}[/]",
            border_style="cyan",
        )
    )

    for idx, inc in enumerate(incidents, 1):
        console.print(Rule(f"Incident {idx} of {len(incidents)}", style="cyan"))
        audit.incident_loaded(inc)
        _print_incident(inc)

        prompt = render_incident_for_agent(inc)
        audit.agent_message("user", prompt)

        console.print("[cyan]Agent investigating...[/]")
        response = await agent.run(prompt)

        text = getattr(response, "text", str(response))
        audit.agent_message("assistant", text)

        console.print()
        console.print(Panel(text, border_style="green", title="[bold]Agent report[/]"))

    audit.run_finished(f"Processed {len(incidents)} incident(s).")
    console.print()
    console.print(
        Panel.fit(
            f"[green]Run complete.[/]\nAudit log: [dim]{audit.path}[/]",
            border_style="green",
        )
    )


@app.command("list-samples")
def list_samples(
    samples_path: Optional[Path] = typer.Option(None, "--samples-path"),
) -> None:
    """List bundled sample incidents."""
    directory = samples_path or _samples_dir()
    if not directory.exists():
        console.print(f"[red]No samples directory at {directory}[/]")
        raise typer.Exit(1)
    table = Table(title=f"Samples in {directory}", border_style="dim")
    table.add_column("Name")
    table.add_column("Title")
    table.add_column("Severity")
    import json

    for path in sorted(directory.glob("*.json")):
        with path.open() as fh:
            data = json.load(fh)
        table.add_row(
            path.stem,
            data.get("title", "?"),
            (data.get("severity", "?") or "?").upper(),
        )
    console.print(table)


@app.command("reset-mocks")
def reset_mocks() -> None:
    """Reset the in-memory mock tenant to its seed state."""
    MOCK_TENANT.reset()
    console.print("[green]Mock tenant reset to seed state.[/]")


@app.command("show-state")
def show_state() -> None:
    """Dump the current mock tenant state as JSON."""
    import json as _json

    console.print(
        Syntax(
            _json.dumps(MOCK_TENANT.snapshot(), indent=2),
            "json",
            theme="ansi_dark",
            line_numbers=False,
        )
    )


@app.command("show-audit")
def show_audit(
    run_id: Optional[str] = typer.Argument(
        None,
        help="Run id (without 'run-' prefix). Omit to show the latest.",
    ),
) -> None:
    """Print an audit log file."""
    cfg = Config.load()
    if run_id:
        path = cfg.audit_dir / f"run-{run_id}.jsonl"
    else:
        candidates = sorted(cfg.audit_dir.glob("run-*.jsonl"))
        if not candidates:
            console.print("[yellow]No audit logs yet.[/]")
            raise typer.Exit(0)
        path = candidates[-1]
    console.print(Rule(str(path), style="dim"))
    console.print(Syntax(path.read_text(), "json", theme="ansi_dark"))


if __name__ == "__main__":
    app()
