"""The seed-and-pivot orchestrator.

User-triggered only. Takes triaged reports' kept seeds (or explicit hypotheses), expands
hop by hop through the applicable workers, filters (benign classification + two-signal
corroboration), writes the graph, promotes newly corroborated attacker-controlled nodes
into the next hop's frontier, then recomputes ownership, retires faded nodes, and checks
for burns. Every provider call rides the quota ledger; exhausted budgets skip, never block.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select

from . import config, db
from .budget import ledger
from .feedback import burns as burnsmod
from .filter import corroborate
from .graph import confidence, ownership
from .hypotheses import manager as hypman
from .workers.base import ARTIFACT_TYPES, NodeRef, RunContext
from .workers.registry import workers_for

# artifact node types worth a second-hop pivot (fingerprints yes; pulses/reports no)
PIVOTABLE_ARTIFACTS = {"jarm", "ja4s", "ja4x", "certificate", "favicon_hash", "title"}
HOST_TYPES = {"ip", "ipv6", "domain", "url", "email", "sha256", "sha1", "md5"}


def _seed_frontier(report_ids: list[str]) -> tuple[list[NodeRef], set[str]]:
    frontier: list[NodeRef] = []
    seed_ids: set[str] = set()
    with db.session() as s:
        for rid in report_ids:
            seeds = s.execute(select(db.Seed).where(db.Seed.report_id == rid, db.Seed.decision == "keep")).scalars()
            for seed in seeds:
                nid = db.node_id(seed.node_type, seed.value)
                seed_ids.add(nid)
                frontier.append(NodeRef(id=nid, type=seed.node_type, value=seed.value, actor=seed.actor,
                                        report_ids=[rid], attrs={"role": seed.role}))
    return frontier, seed_ids


def run(
    report_ids: list[str] | None = None,
    hypothesis_ids: list[str] | None = None,
    *,
    active: bool = False,
    max_hops: int | None = None,
    workers: set[str] | None = None,
    providers: set[str] | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    settings = config.settings()
    max_hops = max_hops or int(settings["max_hops"])
    max_frontier = int(settings["max_frontier_per_hop"])
    log_lines: list[str] = []

    def log(msg: str) -> None:
        log_lines.append(f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {msg}")
        if progress:
            progress(msg)

    with db.session() as s:
        run_row = db.Run(report_ids=report_ids or [], active_mode=active, max_hops=max_hops)
        s.add(run_row)
        s.flush()
        run_id = run_row.id

    ctx = RunContext(run_id=run_id, active=active, log=log, allowed_providers=providers)
    hypman.sync_from_disk()

    frontier: list[NodeRef] = []
    seed_ids: set[str] = set()
    hyp_for_node: dict[str, str] = {}

    if report_ids:
        frontier, seed_ids = _seed_frontier(report_ids)
        log(f"seeded {len(frontier)} kept indicators from {len(report_ids)} report(s)")
        for ref in frontier:
            for hid in hypman.auto_for_seed(ref.type, ref.value, ref.actor, ref.report_ids[0] if ref.report_ids else ""):
                hyp_for_node[ref.id] = hid
    if hypothesis_ids:
        with db.session() as s:
            for hid in hypothesis_ids:
                h = s.get(db.Hypothesis, hid)
                if h is None or not h.active:
                    log(f"[warn] hypothesis {hid} missing or inactive")
                    continue
                for node in hypman.seed_query_nodes(h):
                    frontier.append(node)
                    hyp_for_node[node.id] = hid
        log(f"frontier now {len(frontier)} node(s) incl. hypothesis queries")
    if not frontier:
        return {"ok": False, "error": "nothing to expand: no kept seeds in the given reports and no hypotheses", "run_id": run_id}

    visited: set[str] = set()
    totals = {"candidates": 0, "written_nodes": 0, "written_edges": 0, "artifacts": 0, "leads_new": 0,
              "leads_retested": 0, "promoted_leads": 0, "benign": 0, "discounted": 0}
    hyp_stats: dict[str, dict[str, int]] = {}
    report_scope = (report_ids or [None])[0]

    for hop in range(1, max_hops + 1):
        frontier = [n for n in frontier if n.id not in visited][:max_frontier]
        if not frontier:
            log(f"hop {hop}: frontier empty, stopping")
            break
        log(f"hop {hop}: expanding {len(frontier)} node(s)")
        all_cands = []
        for node in frontier:
            visited.add(node.id)
            for w in workers_for(node.type, ctx, enabled=workers):
                if not w.passive and not active:
                    continue
                try:
                    cands = w.expand(node)
                except Exception as exc:
                    log(f"[warn] {w.name} on {node.id}: {exc.__class__.__name__}: {exc}")
                    continue
                hid = hyp_for_node.get(node.id)
                for c in cands:
                    c.hypothesis_id = hid
                if cands:
                    log(f"  {w.name}({node.id}) -> {len(cands)} candidate(s)")
                all_cands.extend(cands)
        totals["candidates"] += len(all_cands)
        outcome = corroborate.process(all_cands, ctx, report_id=report_scope, seed_ids=seed_ids)
        for k in ("written_edges", "artifacts", "leads_new", "leads_retested", "promoted_leads", "discounted"):
            totals[k] += getattr(outcome, k)
        totals["written_nodes"] += len(outcome.written_nodes)
        totals["benign"] += len(outcome.benign)
        log(f"hop {hop}: {len(outcome.written_nodes)} corroborated, {outcome.leads_new} new leads, "
            f"{len(outcome.benign)} benign, {outcome.artifacts} artifacts")

        for c in all_cands:
            hid = c.hypothesis_id
            if not hid:
                continue
            st = hyp_stats.setdefault(hid, {"candidates": 0, "corroborated": 0, "benign": 0, "held": 0})
            st["candidates"] += 1
            if c.node_id in set(outcome.written_nodes):
                st["corroborated"] += 1
            elif c.node_id in {b for b, _ in outcome.benign}:
                st["benign"] += 1
            else:
                st["held"] += 1

        # next frontier: corroborated hosts + pivotable artifacts, propagating hypothesis lineage
        next_frontier: list[NodeRef] = []
        with db.session() as s:
            for nid in outcome.written_nodes:
                n = s.get(db.Node, nid)
                if n and n.type in HOST_TYPES:
                    next_frontier.append(NodeRef(id=n.id, type=n.type, value=n.value, attrs=n.attrs or {}))
            for c in all_cands:
                if c.artifact and c.node_type in PIVOTABLE_ARTIFACTS and c.node_id not in visited:
                    next_frontier.append(NodeRef(id=c.node_id, type=c.node_type, value=c.value, attrs=c.node_attrs))
        for ref in next_frontier:
            src_hid = hyp_for_node.get(ref.id)
            if src_hid is None:
                # inherit from any parent in this hop
                for c in all_cands:
                    if c.node_id == ref.id and c.hypothesis_id:
                        hyp_for_node[ref.id] = c.hypothesis_id
                        break
        frontier = next_frontier

    for hid, st in hyp_stats.items():
        skipped = sum(ctx.skips.values())
        hypman.record_run(hid, run_id, candidates=st["candidates"], corroborated=st["corroborated"],
                          benign=st["benign"], held=st["held"], skipped=skipped)

    own_counts = ownership.apply()
    retired = confidence.retire_faded()
    new_burns = burnsmod.detect()
    log(f"ownership: {own_counts}; retired {len(retired['retired'])}, reactivated {len(retired['reactivated'])}; "
        f"burns opened: {len(new_burns)}")

    stats = {**totals, "ownership": own_counts, "retired": retired["retired"], "reactivated": retired["reactivated"],
             "burns": [b["hypothesis"] for b in new_burns], "provider_skips": ctx.skips,
             "skip_reasons": ctx.skip_reasons, "provider_calls": ctx.calls, "hops_run": min(max_hops, len(visited) and max_hops)}
    with db.session() as s:
        row = s.get(db.Run, run_id)
        row.finished_at = datetime.now(timezone.utc)
        row.stats = stats
        row.log = log_lines
    return {"ok": True, "run_id": run_id, **stats}
