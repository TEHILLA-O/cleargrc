"""ClearGRC command-line interface."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from cleargrc.config import AppConfig, config_path, ensure_home, load_config, write_config
from cleargrc.engine import current_status, run_scan
from cleargrc.frameworks.loader import get_framework, list_frameworks, load_mappings
from cleargrc.models import PolicyIn, RiskIn, VendorIn
from cleargrc.seed import seed_demo
from cleargrc.storage.db import get_session, init_db
from cleargrc.storage.export import export_bundle
from cleargrc.storage.repository import Repository

app = typer.Typer(help="ClearGRC — continuous compliance and GRC automation.", no_args_is_help=True)
risks_app = typer.Typer(help="Risk register commands.")
vendors_app = typer.Typer(help="Third-party vendor commands.")
policies_app = typer.Typer(help="Policy lifecycle commands.")
app.add_typer(risks_app, name="risks")
app.add_typer(vendors_app, name="vendors")
app.add_typer(policies_app, name="policies")
console = Console()


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


@app.command()
def init() -> None:
    """Create local config, data directory, and SQLite database."""
    ensure_home()
    init_db()
    path = Path.cwd() / "cleargrc.yaml"
    if not path.exists() and not config_path().exists():
        write_config(AppConfig(), path)
        console.print(f"[green]Wrote[/green] {path}")
    else:
        console.print(f"[yellow]Config already present:[/yellow] {config_path()}")
    console.print("[green]ClearGRC initialised.[/green]")


@app.command("seed-demo")
def seed_demo_cmd() -> None:
    """Load demonstration risks, vendors, policies, and config."""
    ensure_home()
    init_db()
    counts = seed_demo()
    console.print(
        f"[green]Seeded demo data[/green]: {counts['risks']} risks, "
        f"{counts['vendors']} vendors, {counts['policies']} policies."
    )


@app.command()
def scan(
    suite: list[str] | None = typer.Option(None, "--suite", help="Limit to one or more suites."),
) -> None:
    """Run automated compliance checks and store evidence."""
    init_db()
    summary = run_scan(load_config(), suites=suite)
    table = Table(title=f"ClearGRC scan #{summary['run_id']}")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Message")
    for item in summary["checks"]:
        colour = {"pass": "green", "fail": "red", "warn": "yellow", "error": "magenta"}.get(item["status"], "white")
        table.add_row(item["check_id"], f"[{colour}]{item['status']}[/{colour}]", item["message"])
    console.print(table)
    console.print(f"Overall readiness: [bold]{summary['overall_readiness']}%[/bold]")


@app.command()
def status() -> None:
    """Show readiness, failing checks, and GRC alerts."""
    init_db()
    data = current_status()
    console.print(f"[bold]Overall readiness:[/bold] {data['overall_readiness']}%")
    table = Table(title="Frameworks")
    table.add_column("Framework")
    table.add_column("Readiness")
    table.add_column("Passing")
    for framework in data["frameworks"]:
        table.add_row(
            framework["name"],
            f"{framework['readiness']}%",
            f"{framework['passing_controls']}/{framework['automated_controls']}",
        )
    console.print(table)
    if data["failing_checks"]:
        fail_table = Table(title="Open findings")
        fail_table.add_column("Check")
        fail_table.add_column("Status")
        fail_table.add_column("Remediation")
        for item in data["failing_checks"]:
            fail_table.add_row(item["check_id"], item["status"], item["remediation"] or item["message"])
        console.print(fail_table)


@app.command()
def frameworks() -> None:
    """List built-in control frameworks."""
    table = Table(title="Frameworks")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Version")
    table.add_column("Controls")
    for framework in list_frameworks():
        table.add_row(framework.id, framework.name, framework.version, str(len(framework.controls)))
    console.print(table)
    console.print(f"Cross-framework mappings: {len(load_mappings())}")


@app.command()
def controls(
    framework: str = typer.Option("iso27001", "--framework", "-f", help="Framework id."),
) -> None:
    """List controls for a framework."""
    item = get_framework(framework)
    table = Table(title=item.name)
    table.add_column("ID")
    table.add_column("Title")
    table.add_column("Checks")
    for control in item.controls:
        table.add_row(control.id, control.title, ", ".join(control.checks) or "manual")
    console.print(table)


@app.command("export")
def export_cmd(
    framework: str | None = typer.Option(None, "--framework", help="Limit export to one framework."),
    out: Path = typer.Option(Path("bundle.zip"), "--out", help="Output zip path."),
) -> None:
    """Export an audit-ready evidence bundle."""
    init_db()
    path = export_bundle(out, framework)
    console.print(f"[green]Wrote evidence bundle[/green] {path}")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address."),
    port: int = typer.Option(8080, help="Bind port."),
) -> None:
    """Serve the dashboard and REST API."""
    init_db()
    uvicorn.run("cleargrc.api.app:create_app", host=host, port=port, factory=True)


def _risks_list() -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        table = Table(title="Risk register")
        table.add_column("ID")
        table.add_column("Title")
        table.add_column("Residual")
        table.add_column("Band")
        table.add_column("Status")
        for risk in repo.list_risks():
            data = repo.risk_to_dict(risk)
            table.add_row(
                str(data["id"]),
                data["title"],
                str(data["residual_score"]),
                data["residual_band"],
                data["status"],
            )
        console.print(table)


@risks_app.callback(invoke_without_command=True)
def risks_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        _risks_list()


@risks_app.command("list")
def risks_list() -> None:
    _risks_list()


@risks_app.command("add")
def risks_add(
    title: str = typer.Option(..., "--title"),
    owner: str = typer.Option("", "--owner"),
    category: str = typer.Option("operational", "--category"),
    inherent_likelihood: int = typer.Option(3, "--inherent-likelihood"),
    inherent_impact: int = typer.Option(3, "--inherent-impact"),
    residual_likelihood: int = typer.Option(2, "--residual-likelihood"),
    residual_impact: int = typer.Option(2, "--residual-impact"),
    next_review_at: str | None = typer.Option(None, "--next-review"),
) -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        risk = repo.create_risk(
            RiskIn(
                title=title,
                owner=owner,
                category=category,
                inherent_likelihood=inherent_likelihood,
                inherent_impact=inherent_impact,
                residual_likelihood=residual_likelihood,
                residual_impact=residual_impact,
                next_review_at=_parse_dt(next_review_at),
            )
        )
        console.print(f"[green]Created risk[/green] #{risk.id}")


@risks_app.command("update")
def risks_update(
    risk_id: int = typer.Argument(...),
    title: str | None = typer.Option(None, "--title"),
    status: str | None = typer.Option(None, "--status"),
    residual_likelihood: int | None = typer.Option(None, "--residual-likelihood"),
    residual_impact: int | None = typer.Option(None, "--residual-impact"),
) -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        current = repo.get_risk(risk_id)
        if current is None:
            raise typer.BadParameter(f"Risk {risk_id} not found")
        payload = repo.risk_to_dict(current)
        data = RiskIn(
            title=title or payload["title"],
            description=payload["description"],
            category=payload["category"],
            owner=payload["owner"],
            inherent_likelihood=payload["inherent_likelihood"],
            inherent_impact=payload["inherent_impact"],
            residual_likelihood=residual_likelihood or payload["residual_likelihood"],
            residual_impact=residual_impact or payload["residual_impact"],
            treatment=payload["treatment"],
            status=status or payload["status"],
            next_review_at=_parse_dt(payload["next_review_at"]) if payload["next_review_at"] else None,
        )
        repo.update_risk(risk_id, data)
        console.print(f"[green]Updated risk[/green] #{risk_id}")


@risks_app.command("delete")
def risks_delete(risk_id: int = typer.Argument(...)) -> None:
    init_db()
    with get_session() as session:
        if not Repository(session).delete_risk(risk_id):
            raise typer.BadParameter(f"Risk {risk_id} not found")
    console.print(f"[green]Deleted risk[/green] #{risk_id}")


def _vendors_list() -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        table = Table(title="Vendors")
        table.add_column("ID")
        table.add_column("Name")
        table.add_column("Tier")
        table.add_column("DPA")
        table.add_column("Next review")
        for vendor in repo.list_vendors():
            data = repo.vendor_to_dict(vendor)
            table.add_row(
                str(data["id"]),
                data["name"],
                data["tier"],
                data["dpa_status"],
                data["next_review_at"] or "—",
            )
        console.print(table)


@vendors_app.callback(invoke_without_command=True)
def vendors_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        _vendors_list()


@vendors_app.command("list")
def vendors_list() -> None:
    _vendors_list()


@vendors_app.command("add")
def vendors_add(
    name: str = typer.Option(..., "--name"),
    tier: str = typer.Option("medium", "--tier"),
    dpa_status: str = typer.Option("missing", "--dpa-status"),
    next_review_at: str | None = typer.Option(None, "--next-review"),
) -> None:
    init_db()
    with get_session() as session:
        vendor = Repository(session).create_vendor(
            VendorIn(name=name, tier=tier, dpa_status=dpa_status, next_review_at=_parse_dt(next_review_at))
        )
        console.print(f"[green]Created vendor[/green] #{vendor.id}")


@vendors_app.command("update")
def vendors_update(
    vendor_id: int = typer.Argument(...),
    dpa_status: str | None = typer.Option(None, "--dpa-status"),
    tier: str | None = typer.Option(None, "--tier"),
    next_review_at: str | None = typer.Option(None, "--next-review"),
) -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        current = repo.get_vendor(vendor_id)
        if current is None:
            raise typer.BadParameter(f"Vendor {vendor_id} not found")
        payload = repo.vendor_to_dict(current)
        repo.update_vendor(
            vendor_id,
            VendorIn(
                name=payload["name"],
                tier=tier or payload["tier"],
                dpa_status=dpa_status or payload["dpa_status"],
                subprocessors=payload["subprocessors"],
                next_review_at=_parse_dt(next_review_at)
                if next_review_at
                else (_parse_dt(payload["next_review_at"]) if payload["next_review_at"] else None),
                last_review_at=_parse_dt(payload["last_review_at"]) if payload["last_review_at"] else None,
                contact=payload["contact"],
                notes=payload["notes"],
            ),
        )
        console.print(f"[green]Updated vendor[/green] #{vendor_id}")


@vendors_app.command("delete")
def vendors_delete(vendor_id: int = typer.Argument(...)) -> None:
    init_db()
    with get_session() as session:
        if not Repository(session).delete_vendor(vendor_id):
            raise typer.BadParameter(f"Vendor {vendor_id} not found")
    console.print(f"[green]Deleted vendor[/green] #{vendor_id}")


def _policies_list() -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        table = Table(title="Policies")
        table.add_column("ID")
        table.add_column("Title")
        table.add_column("Version")
        table.add_column("Status")
        table.add_column("Next review")
        for policy in repo.list_policies():
            data = repo.policy_to_dict(policy)
            table.add_row(
                str(data["id"]),
                data["title"],
                data["version"],
                data["approval_status"],
                data["next_review_at"] or "—",
            )
        console.print(table)


@policies_app.callback(invoke_without_command=True)
def policies_default(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        _policies_list()


@policies_app.command("list")
def policies_list() -> None:
    _policies_list()


@policies_app.command("add")
def policies_add(
    title: str = typer.Option(..., "--title"),
    owner: str = typer.Option("", "--owner"),
    version: str = typer.Option("1.0", "--version"),
    approval_status: str = typer.Option("draft", "--status"),
    next_review_at: str | None = typer.Option(None, "--next-review"),
) -> None:
    init_db()
    with get_session() as session:
        policy = Repository(session).create_policy(
            PolicyIn(
                title=title,
                owner=owner,
                version=version,
                approval_status=approval_status,
                next_review_at=_parse_dt(next_review_at),
                required_acks=["all-staff"],
            )
        )
        console.print(f"[green]Created policy[/green] #{policy.id}")


@policies_app.command("update")
def policies_update(
    policy_id: int = typer.Argument(...),
    approval_status: str | None = typer.Option(None, "--status"),
    version: str | None = typer.Option(None, "--version"),
    next_review_at: str | None = typer.Option(None, "--next-review"),
) -> None:
    init_db()
    with get_session() as session:
        repo = Repository(session)
        current = repo.get_policy(policy_id)
        if current is None:
            raise typer.BadParameter(f"Policy {policy_id} not found")
        payload = repo.policy_to_dict(current)
        repo.update_policy(
            policy_id,
            PolicyIn(
                title=payload["title"],
                version=version or payload["version"],
                owner=payload["owner"],
                review_cycle_days=payload["review_cycle_days"],
                last_reviewed_at=_parse_dt(payload["last_reviewed_at"]) if payload["last_reviewed_at"] else None,
                next_review_at=_parse_dt(next_review_at)
                if next_review_at
                else (_parse_dt(payload["next_review_at"]) if payload["next_review_at"] else None),
                approval_status=approval_status or payload["approval_status"],
                body=payload["body"],
                required_acks=payload["required_acks"],
            ),
        )
        console.print(f"[green]Updated policy[/green] #{policy_id}")


@policies_app.command("delete")
def policies_delete(policy_id: int = typer.Argument(...)) -> None:
    init_db()
    with get_session() as session:
        if not Repository(session).delete_policy(policy_id):
            raise typer.BadParameter(f"Policy {policy_id} not found")
    console.print(f"[green]Deleted policy[/green] #{policy_id}")


@policies_app.command("ack")
def policies_ack(policy_id: int = typer.Argument(...), person: str = typer.Option("all-staff", "--person")) -> None:
    init_db()
    with get_session() as session:
        ack = Repository(session).acknowledge_policy(policy_id, person)
        if ack is None:
            raise typer.BadParameter(f"Policy {policy_id} not found")
    console.print(f"[green]Recorded acknowledgement[/green] for policy #{policy_id}")


# json imported for potential machine-readable CLI output
_ = json
