"""Read-model assembly for the dashboard pages. All confidence is computed at read time."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

import networkx as nx
from sqlalchemy import select

from .. import config, db
from ..graph import confidence as conf
from ..graph.store import load_graph

FINDING_TYPES = {"ip", "ipv6", "domain", "url", "email"}


def _g() -> nx.MultiDiGraph:
    return load_graph(include_benign=True)


def runs() -> list[dict[str, Any]]:
    with db.session() as s:
        rows = list(s.execute(select(db.Run).order_by(db.Run.id.desc())).scalars())
    return [{"id": r.id, "started": r.started_at, "finished": r.finished_at, "reports": r.report_ids,
             "active": r.active_mode, "stats": r.stats or {}} for r in rows]


def run_detail(run_id: int) -> dict[str, Any] | None:
    with db.session() as s:
        r = s.get(db.Run, run_id)
        if not r:
            return None
        edges = list(s.execute(select(db.Edge).where(db.Edge.run_id == run_id)).scalars())
        return {"id": r.id, "started": r.started_at, "finished": r.finished_at, "reports": r.report_ids,
                "active": r.active_mode, "stats": r.stats or {}, "log": r.log or [], "edges_written": len(edges)}


def node_view(g: nx.MultiDiGraph, nid: str) -> dict[str, Any]:
    d = g.nodes[nid]
    return {"id": nid, "type": d.get("type"), "value": d.get("value"), "status": d.get("status"),
            "ownership": d.get("ownership"), "tier": d.get("tier"), "attrs": d.get("attrs", {}),
            "confidence": conf.node_confidence(g, nid), "label": conf.label(conf.node_confidence(g, nid)),
            "first_seen": d.get("first_seen"), "last_seen": d.get("last_seen")}


def findings(actor: str | None = None) -> list[dict[str, Any]]:
    """Publishable: attacker-controlled hosts above the confidence floor, plus how they were found."""
    g = _g()
    floor = float(config.settings()["confidence_floor"])
    out = []
    with db.session() as s:
        for nid, d in g.nodes(data=True):
            if d.get("type") not in FINDING_TYPES:
                continue
            if d.get("ownership") != "attacker_controlled" or d.get("status") == "benign":
                continue
            c = conf.node_confidence(g, nid)
            if c < floor:
                continue
            node_edges = list(s.execute(select(db.Edge).where((db.Edge.src == nid) | (db.Edge.dst == nid))).scalars())
            methods, reports, actors, evid = set(), set(), set(), []
            for e in node_edges:
                if e.report_id:
                    reports.add(e.report_id)
                other = e.dst if e.src == nid else e.src
                og = g.nodes.get(other, {})
                if og.get("type") == "actor":
                    actors.add(og.get("value"))
                for ev in e.evidence:
                    methods.add(f"{ev.worker}/{ev.provider}")
                    evid.append({"relation": e.relation, "signal": ev.signal, "provider": ev.provider,
                                 "summary": ev.summary, "observed": ev.observed_at})
            if actor and actor not in actors:
                continue
            out.append({**node_view(g, nid), "methods": sorted(methods), "reports": sorted(reports),
                        "actors": sorted(a for a in actors if a), "evidence": evid[:12],
                        "signals": sorted({e.signal_class for e in node_edges if e.signal_class})})
    out.sort(key=lambda x: -x["confidence"])
    return out


def unattributed() -> list[dict[str, Any]]:
    """Corroborated infrastructure with no path to any input report's actor — new-infra findings."""
    g = _g()
    floor = float(config.settings()["confidence_floor"])
    attributed = set()
    for nid, d in g.nodes(data=True):
        if d.get("type") == "actor":
            for anc in nx.ancestors(g, nid):
                attributed.add(anc)
            attributed.add(nid)
    out = []
    for nid, d in g.nodes(data=True):
        if d.get("type") not in FINDING_TYPES or nid in attributed:
            continue
        if d.get("status") in {"benign", "retired"}:
            continue
        c = conf.node_confidence(g, nid)
        if c < floor:
            continue
        out.append(node_view(g, nid))
    out.sort(key=lambda x: -x["confidence"])
    return out


def leads() -> list[dict[str, Any]]:
    with db.session() as s:
        rows = list(s.execute(select(db.Lead).where(db.Lead.status == "held").order_by(db.Lead.last_seen.desc())).scalars())
    return [{"id": l.id, "node": f"{l.node_type}:{l.value}", "via": l.via_node, "relation": l.relation,
             "signal": l.signal_class, "provider": l.provider, "worker": l.worker, "summary": l.summary,
             "retests": l.retests, "first_seen": l.first_seen, "report": l.report_id} for l in rows]


def report_page(report_id: str) -> dict[str, Any] | None:
    g = _g()
    with db.session() as s:
        rep = s.get(db.Report, report_id)
        if not rep:
            return None
        seed_rows = list(s.execute(select(db.Seed).where(db.Seed.report_id == report_id)).scalars())
    rid_node = db.node_id("report", report_id)
    cluster_nodes: set[str] = set()
    if rid_node in g:
        und = g.to_undirected(as_view=True)
        # nodes within 3 hops of the report node, excluding other reports
        for nid, dist in nx.single_source_shortest_path_length(und, rid_node, cutoff=4).items():
            if g.nodes[nid].get("type") not in {"report"}:
                cluster_nodes.add(nid)
    discovered = []
    seeds_set = {db.node_id(sr.node_type, sr.value) for sr in seed_rows if sr.decision == "keep"}
    for nid in cluster_nodes:
        d = g.nodes[nid]
        if d.get("type") in FINDING_TYPES and nid not in seeds_set and d.get("status") not in {"benign"}:
            discovered.append(node_view(g, nid))
    discovered.sort(key=lambda x: -x["confidence"])
    return {
        "report": {"id": rep.id, "title": rep.title, "source": rep.source, "url": rep.url, "published": rep.published,
                   "score": rep.quality_score, "actors": rep.actors, "families": rep.families, "attack_ids": rep.attack_ids,
                   "extracted": rep.extracted_at, "triaged": rep.triaged_at},
        "seeds": [{"type": sr.node_type, "value": sr.value, "decision": sr.decision, "role": sr.role,
                   "actor": sr.actor, "confidence": sr.confidence, "rationale": sr.rationale} for sr in seed_rows],
        "discovered": discovered,
    }


def graph_json(center: str | None = None, hops: int = 3, max_nodes: int = 400) -> dict[str, Any]:
    g = _g()
    if center and center in g:
        und = g.to_undirected(as_view=True)
        keep = set(nx.single_source_shortest_path_length(und, center, cutoff=hops).keys())
        sub = g.subgraph(keep)
    else:
        sub = g
    nodes, edges = [], []
    for nid, d in list(sub.nodes(data=True))[:max_nodes]:
        c = conf.node_confidence(g, nid)
        nodes.append({"data": {"id": nid, "label": (d.get("value") or nid)[:40], "type": d.get("type"),
                               "ownership": d.get("ownership"), "status": d.get("status"), "confidence": c}})
    ids = {n["data"]["id"] for n in nodes}
    for u, v, ed in sub.edges(data=True):
        if u in ids and v in ids:
            c = conf.edge_confidence(sensor=ed.get("sensor", "scan"), relation=ed.get("relation", "default"),
                                     last_seen=ed.get("last_seen"), corroborating=ed.get("corroborating"))
            edges.append({"data": {"source": u, "target": v, "relation": ed.get("relation"),
                                   "signal": ed.get("signal_class"), "confidence": round(c, 2)}})
    return {"nodes": nodes, "edges": edges}


def node_detail(nid: str) -> dict[str, Any] | None:
    g = _g()
    if nid not in g:
        return None
    view = node_view(g, nid)
    with db.session() as s:
        node_edges = list(s.execute(select(db.Edge).where((db.Edge.src == nid) | (db.Edge.dst == nid))).scalars())
        rows = []
        for e in node_edges:
            other = e.dst if e.src == nid else e.src
            direction = "->" if e.src == nid else "<-"
            ec = conf.edge_confidence(sensor=e.sensor, relation=e.relation, last_seen=e.last_seen, corroborating=e.corroborating_signals)
            rows.append({"other": other, "direction": direction, "relation": e.relation, "signal": e.signal_class,
                         "sensor": e.sensor, "confidence": round(ec, 3), "first_seen": e.first_seen, "last_seen": e.last_seen,
                         "hypothesis": e.hypothesis_id, "report": e.report_id,
                         "evidence": [{"provider": ev.provider, "worker": ev.worker, "summary": ev.summary,
                                       "observed": ev.observed_at} for ev in e.evidence]})
    view["edges"] = sorted(rows, key=lambda r: -r["confidence"])
    return view


def hypotheses_page() -> list[dict[str, Any]]:
    from ..hypotheses import manager

    out = []
    for h in manager.list_all(include_auto=True):
        p = manager.precision(h.id)
        out.append({"id": h.id, "actor": h.actor, "statement": h.statement, "workers": h.workers,
                    "schedule": h.schedule, "version": h.version, "auto": h.auto, "active": h.active,
                    "backtest": h.backtest_precision, **p})
    out.sort(key=lambda x: (x["auto"], -(x["precision"] or 0)))
    return out


def summary_counts() -> dict[str, int]:
    with db.session() as s:
        from sqlalchemy import func

        return {
            "reports": s.execute(select(func.count(db.Report.id)).where(db.Report.accepted.is_(True))).scalar_one(),
            "nodes": s.execute(select(func.count(db.Node.id))).scalar_one(),
            "edges": s.execute(select(func.count(db.Edge.id))).scalar_one(),
            "leads": s.execute(select(func.count(db.Lead.id)).where(db.Lead.status == "held")).scalar_one(),
            "runs": s.execute(select(func.count(db.Run.id))).scalar_one(),
            "burns": s.execute(select(func.count(db.Burn.id)).where(db.Burn.status == "open")).scalar_one(),
        }
