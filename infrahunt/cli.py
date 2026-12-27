"""infrahunt CLI — every pipeline stage is an explicit, user-triggered command."""
from __future__ import annotations

import json
from pathlib import Path

import typer
from rich import print as rprint
from rich.console import Console
from rich.table import Table

from . import config, db

app = typer.Typer(no_args_is_help=True, help="Seed-and-pivot attacker-infrastructure hunting on free data sources.")
sources_app = typer.Typer(no_args_is_help=True, help="Curated threat-intel feeds.")
seeds_app = typer.Typer(no_args_is_help=True, help="Triaged seed files.")
hyp_app = typer.Typer(no_args_is_help=True, help="Hypotheses (saved generators).")
app.add_typer(sources_app, name="sources")
app.add_typer(seeds_app, name="seeds")
app.add_typer(hyp_app, name="hypothesis")

console = Console()


@sources_app.command("pull")
def sources_pull(
    since_days: int = typer.Option(2, help="Only feed entries newer than this many days."),
    limit: int = typer.Option(10, help="Max new articles per feed."),
    only: list[str] = typer.Option(None, help="Substring filter on feed names."),
    dry_run: bool = typer.Option(False, help="List what would be fetched without fetching."),
):
    """Fetch the daily list of reports from the configured feeds, gate on quality, store."""
    from .sources import registry

    res = registry.pull(since_days=since_days, limit_per_feed=limit, only=only or None, dry_run=dry_run)
    rprint(f"[green]accepted[/green]: {len(res.accepted)}  [yellow]rejected (quality)[/yellow]: {len(res.rejected)}  "
           f"existing: {res.skipped_existing}  filtered: {res.skipped_filter}  errors: {len(res.errors)}")
    for r in res.rejected:
        rprint(f"  [yellow]rejected[/yellow] {r['id']} score={r['score']} {r['source']}: {r['title'][:70]}")
    for e in res.errors[:15]:
        rprint(f"  [red]error[/red] {e}")
    if res.accepted and not dry_run:
        rprint("\nNext: [bold]infrahunt reports[/bold] to list, then [bold]infrahunt extract <id>[/bold]")
    for a in res.accepted:
        rprint(f"  [green]{a}[/green]")


@sources_app.command("sync-aliases")
def sources_sync_aliases():
    """Download MISP Galaxy actor + Malpedia family alias tables (used by the quality gate)."""
    from .sources import aliases

    counts = aliases.sync()
    rprint({"downloaded": counts})


@sources_app.command("list")
def sources_list():
    """Show the configured feeds."""
    t = Table("name", "kind", "weight", "url")
    for f in config.feeds_config():
        t.add_row(f["name"], f.get("kind", "rss"), str(f.get("weight", "")), f["url"])
    console.print(t)


@app.command("report")
def report_cmd(
    action: str = typer.Argument(help="'add' is the only action: ingest a report by URL or file path."),
    target: str = typer.Argument(help="URL or local file (.md/.txt/.html) of the threat report."),
    source: str = typer.Option("manual", help="Source label."),
    force: bool = typer.Option(True, help="Accept even if the quality gate scores it low."),
):
    """Ingest a single threat report (the user-trigger input path)."""
    if action != "add":
        raise typer.BadParameter("only 'report add <url|file>' is supported")
    from .sources import registry

    rep, accepted = registry.add_report(target, source=source, force=force)
    rprint(f"report [bold]{rep.id}[/bold] '{rep.title[:70]}' quality={rep.quality_score} accepted={accepted}")
    rprint(f"Next: [bold]infrahunt extract {rep.id}[/bold], then [bold]/triage-iocs {rep.id}[/bold] in Claude Code.")


@app.command("reports")
def reports_list(all: bool = typer.Option(False, "--all", help="Include quality-rejected reports.")):
    """List stored reports and their pipeline state."""
    from .sources import registry

    t = Table("id", "score", "source", "title", "extracted", "triaged")
    for r in registry.list_reports(accepted_only=not all):
        t.add_row(r.id, str(r.quality_score), r.source[:24], (r.title or "")[:48],
                  "✓" if r.extracted_at else "-", "✓" if r.triaged_at else "-")
    console.print(t)


@app.command("extract")
def extract_cmd(report_ids: list[str] = typer.Argument(help="Report id(s) from 'infrahunt reports'.")):
    """Extract indicator candidates (deterministic). Triage them with /triage-iocs in Claude Code."""
    from .extract import candidates

    for rid in report_ids:
        path = candidates.extract(rid)
        data = json.loads(Path(path).read_text())
        rprint(f"[green]{rid}[/green]: {sum(data['counts'].values())} candidates -> {path}")
        rprint(f"  counts: {data['counts']}")
    rprint("\nNext: run [bold]/triage-iocs <report-id>[/bold] in Claude Code to produce data/seeds/<id>.json")


@seeds_app.command("load")
def seeds_load(report_id: str = typer.Argument(help="Report id whose seed file to validate and load.")):
    """Validate data/seeds/<id>.json (written by /triage-iocs) and load kept seeds into the graph."""
    from .seeds import load as seedload

    res = seedload.load(report_id)
    if not res.get("ok"):
        rprint("[red]validation failed[/red]:")
        for e in res.get("errors", []):
            rprint(f"  - {e}")
        raise typer.Exit(1)
    rprint(f"[green]loaded[/green] report {report_id}: kept_infra={res['kept_infra']} kept_hashes={res['kept_hashes']} "
           f"held={res['held']} dropped={res['dropped']}")
    rprint(f"Next: [bold]infrahunt run --report {report_id}[/bold]")


@seeds_app.command("schema")
def seeds_schema():
    """Print the JSON schema the seed file must satisfy."""
    from .seeds.schema import json_schema

    rprint(json.dumps(json_schema(), indent=2))


@app.command("run")
def run_cmd(
    report: list[str] = typer.Option(None, "--report", "-r", help="Report id(s) whose kept seeds to expand."),
    hypothesis: list[str] = typer.Option(None, "--hypothesis", "-H", help="Hypothesis id(s) to run."),
    active: bool = typer.Option(False, "--active", help="Allow low-volume local fingerprinting of candidates (target can observe)."),
    hops: int = typer.Option(None, help="Override max pivot depth."),
    worker: list[str] = typer.Option(None, help="Restrict to these workers."),
    provider: list[str] = typer.Option(None, help="Restrict to these providers (e.g. keyless only)."),
):
    """Run the seed-and-pivot loop (user-triggered)."""
    from . import runner

    res = runner.run(report or None, hypothesis or None, active=active, max_hops=hops,
                     workers=set(worker) if worker else None, providers=set(provider) if provider else None,
                     progress=lambda m: rprint(f"[dim]{m}[/dim]"))
    if not res.get("ok"):
        rprint(f"[red]{res.get('error')}[/red]")
        raise typer.Exit(1)
    rprint(f"\n[bold green]run {res['run_id']} complete[/bold green]: {res['written_nodes']} corroborated nodes, "
           f"{res['written_edges']} edges, {res['leads_new']} new leads, {res['benign']} benign, "
           f"{res['artifacts']} artifacts")
    if res.get("provider_skips"):
        rprint(f"[yellow]provider skips[/yellow]: {res['provider_skips']}")
    rprint(f"Next: [bold]infrahunt serve[/bold] and open http://127.0.0.1:8787/runs/{res['run_id']}")


@hyp_app.command("list")
def hyp_list(auto: bool = typer.Option(False, help="Include auto-instantiated hypotheses.")):
    from .hypotheses import manager

    manager.sync_from_disk()
    t = Table("id", "actor", "workers", "schedule", "v", "backtest", "statement")
    for h in manager.list_all(include_auto=auto):
        t.add_row(h.id[:44], h.actor or "-", ",".join(h.workers), h.schedule, str(h.version),
                  str(h.backtest_precision) if h.backtest_precision is not None else "-", h.statement[:50])
    console.print(t)


@hyp_app.command("backtest")
def hyp_backtest(hypothesis_id: str):
    """Run a hypothesis against already-held graph/cache data only (no live calls)."""
    from .hypotheses import manager

    manager.sync_from_disk()
    rprint(manager.backtest(hypothesis_id))


@hyp_app.command("precision")
def hyp_precision(hypothesis_id: str):
    from .hypotheses import manager

    rprint(manager.precision(hypothesis_id))


@app.command("burns")
def burns_cmd():
    """Show open burns (hypotheses that stopped hitting while the actor stayed visible)."""
    from .feedback import burns

    rows = burns.open_burns()
    if not rows:
        rprint("no open burns")
        return
    for b in rows:
        rprint(f"[red]{b.hypothesis_id}[/red] actor={b.actor} last_hit={b.last_hit_at}")
        rprint(f"  stable: {b.stable_attributes}")
        rprint(f"  -> {b.suggested_hypothesis}")


@app.command("providers")
def providers_cmd():
    """Show provider availability and free-tier budget state."""
    from .budget import ledger
    from .providers import registry as preg

    t = Table("provider", "key", "available", "budget (used/limit per window)", "cached", "skipped", "notes")
    usage = ledger.usage_all()
    for p in preg.all_status():
        u = usage.get(p["name"], {})
        windows = " ".join(f"{w['used']}/{w['limit']}/{w['window'][:3]}" for w in u.get("windows", [])) or "polite-rate"
        t.add_row(p["name"], "yes" if p["requires_key"] else "no",
                  "[green]✓[/green]" if p["available"] else f"[red]✗[/red] {p['reason']}",
                  windows, str(u.get("cached_total", 0)), str(u.get("skipped_total", 0)), (p["notes"] or "")[:40])
    console.print(t)


@app.command("export")
def export_cmd(
    fmt: str = typer.Argument(help="stix | csv | json"),
    out: Path = typer.Option(Path("export"), help="Output path (without extension)."),
    actor: str = typer.Option(None, help="Restrict to one actor."),
):
    """Export publishable findings (attacker-controlled, corroborated, above confidence floor)."""
    from .dashboard import exports

    path = exports.export(fmt, out, actor=actor)
    rprint(f"[green]wrote[/green] {path}")


@app.command("serve")
def serve_cmd(
    port: int = typer.Option(None, help="Dashboard port (default 8787 or INFRAHUNT_DASHBOARD_PORT)."),
    host: str = typer.Option("127.0.0.1", help="Bind address (local only by default)."),
):
    """Serve the local browser dashboard."""
    import os

    import uvicorn

    from .dashboard.app import create_app

    port = port or int(os.environ.get("INFRAHUNT_DASHBOARD_PORT", "8787"))
    rprint(f"[bold]infrahunt dashboard[/bold] -> http://{host}:{port}")
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command("status")
def status_cmd():
    """One-screen pipeline status."""
    from sqlalchemy import func, select

    db.engine()
    with db.session() as s:
        n_rep = s.execute(select(func.count(db.Report.id)).where(db.Report.accepted.is_(True))).scalar_one()
        n_seeds = s.execute(select(func.count(db.Seed.id)).where(db.Seed.decision == "keep")).scalar_one()
        n_nodes = s.execute(select(func.count(db.Node.id))).scalar_one()
        n_edges = s.execute(select(func.count(db.Edge.id))).scalar_one()
        n_leads = s.execute(select(func.count(db.Lead.id)).where(db.Lead.status == "held")).scalar_one()
        n_runs = s.execute(select(func.count(db.Run.id))).scalar_one()
    rprint({"reports": n_rep, "kept_seeds": n_seeds, "nodes": n_nodes, "edges": n_edges, "held_leads": n_leads, "runs": n_runs,
            "data_dir": str(config.DATA_DIR)})


if __name__ == "__main__":
    app()
