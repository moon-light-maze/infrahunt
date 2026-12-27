"""Hypothesis ("generator") objects: analyst-authored YAML files plus auto-instantiated
defaults from seeds. Each stores a statement, an executable query, scope, schedule, version
and its full run history; precision is measured, and a hypothesis must be backtested against
already-held data before it is allowed to run forward.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select

from .. import config, db
from ..workers.base import NodeRef
from ..workers.registry import BY_NAME


def sync_from_disk() -> list[str]:
    """Load hypotheses/*.yaml into the DB (id keyed; file wins on version bump)."""
    loaded = []
    config.ensure_dirs()
    for p in sorted(config.HYPOTHESES_DIR.glob("*.yaml")):
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not data.get("id"):
            continue
        with db.session() as s:
            h = s.get(db.Hypothesis, data["id"])
            if h is None:
                h = db.Hypothesis(id=data["id"])
                s.add(h)
            elif int(data.get("version", 1)) <= h.version and h.source_path:
                continue  # unchanged
            h.actor = data.get("actor")
            h.statement = data.get("statement", "")
            h.workers = data.get("workers", [])
            h.query = data.get("query", {})
            h.schedule = data.get("schedule", "on_demand")
            h.version = int(data.get("version", 1))
            h.requires_signals = int(data.get("requires_signals", 2))
            h.active = bool(data.get("active", True))
            h.auto = False
            h.source_path = str(p)
        loaded.append(data["id"])
    return loaded


def auto_for_seed(seed_node_type: str, seed_value: str, actor: str | None, report_id: str) -> list[str]:
    """Instantiate one default hypothesis per worker applicable to this seed type."""
    made = []
    for wname, wcls in BY_NAME.items():
        if seed_node_type not in wcls.applies_to:
            continue
        hid = f"auto:{report_id}:{wname}:{seed_node_type}:{seed_value}"[:200]
        with db.session() as s:
            if s.get(db.Hypothesis, hid):
                continue
            s.add(db.Hypothesis(
                id=hid, actor=actor,
                statement=f"Infrastructure related to {seed_value} ({actor or 'unattributed'}) is discoverable via {wcls.technique}.",
                workers=[wname], query={"seed_type": seed_node_type, "seed_value": seed_value},
                schedule="on_run", version=1, requires_signals=2, auto=True, active=True,
            ))
        made.append(hid)
    return made


def seed_query_nodes(h: db.Hypothesis) -> list[NodeRef]:
    """Materialize the node(s) a hypothesis expands from."""
    q = h.query or {}
    out: list[NodeRef] = []
    if q.get("seed_type") and q.get("seed_value"):
        out.append(NodeRef(id=f"{q['seed_type']}:{q['seed_value']}", type=q["seed_type"], value=q["seed_value"], actor=h.actor))
    for key, ntype in (("jarm", "jarm"), ("ja4s", "ja4s"), ("ja4x", "ja4x"), ("cert_sha256", "certificate"),
                       ("domain", "domain"), ("ip", "ip"), ("favicon_md5", "favicon_hash"), ("title", "title")):
        v = q.get(key)
        if v:
            vals = v if isinstance(v, list) else [v]
            for val in vals:
                nid = f"{ntype}:{val}"
                if ntype == "title" and not str(val).startswith("title:"):
                    nid, val = f"title:title:{val}", f"title:{val}"
                out.append(NodeRef(id=nid, type=ntype, value=str(val), actor=h.actor))
    return out


def record_run(hypothesis_id: str, run_id: int | None, *, candidates: int, corroborated: int, benign: int, held: int, skipped: int, notes: str = "") -> None:
    with db.session() as s:
        s.add(db.HypothesisRun(hypothesis_id=hypothesis_id, run_id=run_id, candidates=candidates,
                               corroborated=corroborated, benign=benign, held=held, skipped_quota=skipped, notes=notes))


def precision(hypothesis_id: str) -> dict[str, Any]:
    with db.session() as s:
        runs = list(s.execute(select(db.HypothesisRun).where(db.HypothesisRun.hypothesis_id == hypothesis_id)
                              .order_by(db.HypothesisRun.ran_at)).scalars())
    total_c = sum(r.candidates for r in runs)
    total_ok = sum(r.corroborated for r in runs)
    total_b = sum(r.benign for r in runs)
    return {
        "runs": len(runs),
        "candidates": total_c,
        "corroborated": total_ok,
        "benign": total_b,
        "precision": round(total_ok / total_c, 3) if total_c else None,
        "last_hit_at": max((r.ran_at for r in runs if r.corroborated > 0), default=None),
        "last_run_at": runs[-1].ran_at if runs else None,
    }


def backtest(hypothesis_id: str) -> dict[str, Any]:
    """Run the hypothesis against data already in the graph + provider cache only.

    No live calls: the RunContext gets an empty allowed-provider set, so workers can only
    produce candidates from computation and the store. Precision here is 'of the candidates
    this query yields from held data, how many are already corroborated/benign in the graph'.
    """
    from ..workers.base import RunContext
    from ..workers.registry import BY_NAME as WORKERS

    with db.session() as s:
        h = s.get(db.Hypothesis, hypothesis_id)
        if h is None:
            return {"ok": False, "error": f"no hypothesis {hypothesis_id}"}
    ctx = RunContext(run_id=None, active=False, allowed_providers=set())
    nodes = seed_query_nodes(h)
    candidates = []
    for node in nodes:
        for wname in h.workers:
            wcls = WORKERS.get(wname)
            if wcls and node.type in wcls.applies_to:
                try:
                    candidates.extend(wcls(ctx).expand(node))
                except Exception:
                    continue
    known_ok = known_benign = unknown = 0
    with db.session() as s:
        for c in candidates:
            n = s.get(db.Node, c.node_id)
            if n is None:
                unknown += 1
            elif n.status == "benign":
                known_benign += 1
            else:
                known_ok += 1
    result = {
        "ok": True, "hypothesis": hypothesis_id, "nodes_tested": len(nodes), "candidates": len(candidates),
        "already_corroborated": known_ok, "already_benign": known_benign, "novel": unknown,
        "precision_floor": round(known_ok / max(1, known_ok + known_benign), 3) if (known_ok + known_benign) else None,
        "note": "cache/graph-only backtest; live providers untouched",
    }
    with db.session() as s:
        h = s.get(db.Hypothesis, hypothesis_id)
        if h and result["precision_floor"] is not None:
            h.backtest_precision = result["precision_floor"]
    return result


def list_all(include_auto: bool = True) -> list[db.Hypothesis]:
    with db.session() as s:
        q = select(db.Hypothesis).order_by(db.Hypothesis.created_at.desc())
        if not include_auto:
            q = q.where(db.Hypothesis.auto.is_(False))
        return list(s.execute(q).scalars())
