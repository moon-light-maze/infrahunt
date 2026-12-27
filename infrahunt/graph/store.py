"""Graph persistence helpers over the SQLite tables, plus a NetworkX loader."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import db

ROLE_OWNERSHIP = {
    "c2": "attacker_controlled",
    "payload_host": "attacker_controlled",
    "phishing_sender": "attacker_controlled",
    "phishing_domain": "attacker_controlled",
    "redirector": "attacker_controlled",
    "exfil": "attacker_controlled",
    "staging": "attacker_controlled",
    "scanner_source": "ambiguous",
    "operator_registrant": "operator_artifact",
    "fingerprint": "operator_artifact",
    "sample_hash": "operator_artifact",
    "victim_infra": "compromised_third_party",
}
ROLE_TIER = {
    "c2": 2, "payload_host": 2, "redirector": 2, "exfil": 2, "staging": 2, "phishing_domain": 2,
    "phishing_sender": 3, "operator_registrant": 3, "fingerprint": 3, "sample_hash": 3,
    "victim_infra": 1, "scanner_source": 1,
}


def now() -> datetime:
    return datetime.now(timezone.utc)


def upsert_node(
    s: Session,
    node_type: str,
    value: str,
    *,
    status: str | None = None,
    ownership: str | None = None,
    tier: int | None = None,
    attrs: dict[str, Any] | None = None,
    touch: bool = True,
) -> db.Node:
    nid = db.node_id(node_type, value)
    node = s.get(db.Node, nid)
    if node is None:
        node = db.Node(id=nid, type=node_type, value=value, status=status or "probable", ownership=ownership or "ambiguous", tier=tier, attrs=attrs or {})
        s.add(node)
        s.flush()
        return node
    if touch:
        node.last_seen = now()
        if node.status == "retired":
            node.status = "reactivated"
            node.attrs = {**(node.attrs or {}), "reactivated_at": now().isoformat()}
    if status and _status_rank(status) > _status_rank(node.status):
        node.status = status
    if ownership and ownership != "ambiguous" and node.ownership == "ambiguous":
        node.ownership = ownership
    if tier is not None and node.tier is None:
        node.tier = tier
    if attrs:
        node.attrs = {**(node.attrs or {}), **attrs}
    return node


def _status_rank(status: str) -> int:
    return {"benign": -1, "retired": 0, "reactivated": 1, "probable": 2, "seed": 3, "confirmed": 4}.get(status, 1)


def upsert_edge(
    s: Session,
    src: str,
    dst: str,
    relation: str,
    *,
    signal_class: str,
    sensor: str,
    hypothesis_id: str | None = None,
    report_id: str | None = None,
    run_id: int | None = None,
    corroborating: list[str] | None = None,
) -> db.Edge:
    edge = s.execute(select(db.Edge).where(db.Edge.src == src, db.Edge.dst == dst, db.Edge.relation == relation)).scalar_one_or_none()
    if edge is None:
        edge = db.Edge(
            src=src, dst=dst, relation=relation, signal_class=signal_class, sensor=sensor,
            hypothesis_id=hypothesis_id, report_id=report_id, run_id=run_id, corroborating_signals=corroborating or [],
        )
        s.add(edge)
        s.flush()
        return edge
    edge.last_seen = now()
    if corroborating:
        edge.corroborating_signals = sorted(set(edge.corroborating_signals or []) | set(corroborating))
    if run_id:
        edge.run_id = run_id
    return edge


def add_evidence(s: Session, edge: db.Edge, *, provider: str, worker: str, signal: str, summary: str, raw: dict | None = None) -> db.Evidence:
    ev = db.Evidence(edge_id=edge.id, provider=provider, worker=worker, signal=signal, summary=summary[:2000], raw=raw or {})
    s.add(ev)
    return ev


def load_graph(include_benign: bool = False) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    with db.session() as s:
        for n in s.execute(select(db.Node)).scalars():
            if not include_benign and n.status == "benign":
                continue
            g.add_node(n.id, type=n.type, value=n.value, tier=n.tier, ownership=n.ownership, status=n.status,
                       first_seen=n.first_seen, last_seen=n.last_seen, attrs=n.attrs or {})
        for e in s.execute(select(db.Edge)).scalars():
            if e.src in g and e.dst in g:
                g.add_edge(e.src, e.dst, key=e.id, relation=e.relation, signal_class=e.signal_class, sensor=e.sensor,
                           first_seen=e.first_seen, last_seen=e.last_seen, corroborating=e.corroborating_signals or [],
                           hypothesis_id=e.hypothesis_id, report_id=e.report_id, run_id=e.run_id)
    return g


def node_edges(s: Session, node_id: str) -> list[db.Edge]:
    return list(s.execute(select(db.Edge).where((db.Edge.src == node_id) | (db.Edge.dst == node_id))).scalars())
