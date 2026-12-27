"""Computed, decaying confidence.

Edge confidence = sensor weight x corroboration bonus x 0.5^(age / half_life[relation]).
Node confidence = noisy-OR over its edges. Nothing is stored; a dashboard read a month
later shows the score a month later. Nodes whose confidence sinks below the floor are
retired (never deleted) and a retired node seen again is flagged as reactivated.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Iterable

import networkx as nx
from sqlalchemy import select

from .. import config, db


def _aware(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def half_life_days(relation: str) -> float:
    hl = config.settings()["half_lives_days"]
    return float(hl.get(relation, hl["default"]))


def edge_confidence(*, sensor: str, relation: str, last_seen: datetime | None, corroborating: Iterable[str] | None, now: datetime | None = None) -> float:
    now = now or datetime.now(timezone.utc)
    w = float(config.settings()["sensor_weights"].get(sensor, 0.6))
    age_days = max(0.0, (now - _aware(last_seen)).total_seconds() / 86400.0)
    decay = 0.5 ** (age_days / half_life_days(relation))
    n_corr = len(set(corroborating or []))
    bonus = 1.0 + 0.15 * max(0, n_corr - 1)
    return max(0.0, min(1.0, w * decay * bonus))


def node_confidence(g: nx.MultiDiGraph, node_id: str, now: datetime | None = None) -> float:
    if node_id not in g:
        return 0.0
    data = g.nodes[node_id]
    if data.get("status") == "benign":
        return 0.0
    prod = 1.0
    seen_any = False
    for _, _, ed in list(g.in_edges(node_id, data=True)) + list(g.out_edges(node_id, data=True)):
        if ed.get("relation") in {"reports_on"}:
            continue
        c = edge_confidence(sensor=ed.get("sensor", "scan"), relation=ed.get("relation", "default"), last_seen=ed.get("last_seen"),
                            corroborating=ed.get("corroborating"), now=now)
        prod *= (1.0 - c)
        seen_any = True
    if not seen_any:
        return 0.0
    conf = 1.0 - prod
    if data.get("status") == "confirmed":
        conf = max(conf, 0.9)
    return round(conf, 3)


def all_node_confidence(g: nx.MultiDiGraph, now: datetime | None = None) -> dict[str, float]:
    return {n: node_confidence(g, n, now) for n in g.nodes}


def retire_faded(g: nx.MultiDiGraph | None = None) -> dict[str, Any]:
    """Set status=retired on nodes whose computed confidence fell below retire_below."""
    from .store import load_graph

    g = g or load_graph()
    floor = float(config.settings()["retire_below"])
    retired, reactivated = [], []
    with db.session() as s:
        for nid in g.nodes:
            data = g.nodes[nid]
            if data.get("type") in {"actor", "report"} or data.get("status") in {"seed", "confirmed", "benign"}:
                continue
            conf = node_confidence(g, nid)
            node = s.get(db.Node, nid)
            if node is None:
                continue
            if conf < floor and node.status not in {"retired"}:
                node.status = "retired"
                node.attrs = {**(node.attrs or {}), "retired_at": datetime.now(timezone.utc).isoformat(), "retired_conf": conf}
                retired.append(nid)
            elif node.status == "reactivated":
                reactivated.append(nid)
    return {"retired": retired, "reactivated": reactivated}


def label(conf: float) -> str:
    if conf >= 0.8:
        return "high"
    if conf >= 0.5:
        return "medium"
    if conf >= 0.25:
        return "low"
    return "faint"
