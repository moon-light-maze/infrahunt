"""Two-signal corroboration and the held-leads queue.

A host becomes an edge in the graph only when at least two *independent* signal
classes agree (e.g. shared JA4X and shared hosting neighbourhood). One signal is a
lead: stored, shown in the dashboard, and re-tested on later runs — never discarded.
Existing graph knowledge counts: a node already present with a `dns` edge from an
earlier run is corroborated by a `tls_fp` hit today.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select

from .. import db
from ..graph import store
from ..workers.base import Candidate, RunContext
from . import benign

# signal classes that never count towards corroboration on their own
WEAK_ONLY = {"hosting", "aggregator"}
# pairs treated as the same evidence (not independent)
EQUIVALENT = {frozenset({"hosting", "scan"}), frozenset({"cert", "tls_fp"})}


def _independent(classes: set[str]) -> int:
    """Count independent signal classes, collapsing equivalent pairs."""
    cls = set(classes)
    for pair in EQUIVALENT:
        if pair <= cls:
            cls -= pair
            cls.add("+".join(sorted(pair)))
    return len(cls)


@dataclass
class Outcome:
    written_nodes: list[str] = field(default_factory=list)
    written_edges: int = 0
    artifacts: int = 0
    leads_new: int = 0
    leads_retested: int = 0
    promoted_leads: int = 0
    benign: list[tuple[str, str]] = field(default_factory=list)
    discounted: int = 0
    log: list[str] = field(default_factory=list)


def _write_candidate(s, c: Candidate, run_id: int | None, report_id: str | None, status: str, ownership: str | None, corroborating: list[str]) -> None:
    src_type, src_val = c.via_node.split(":", 1)
    store.upsert_node(s, src_type, src_val, touch=False)
    node = store.upsert_node(s, c.node_type, c.value, status=status, ownership=ownership, attrs=c.node_attrs)
    src, dst = (node.id, c.via_node) if c.reverse else (c.via_node, node.id)
    edge = store.upsert_edge(s, src, dst, c.relation, signal_class=c.signal_class, sensor=c.sensor,
                             hypothesis_id=c.hypothesis_id, report_id=report_id, run_id=run_id, corroborating=corroborating)
    store.add_evidence(s, edge, provider=c.provider, worker=c.worker, signal=c.signal_class, summary=c.summary, raw=c.raw)


def process(candidates: list[Candidate], ctx: RunContext, *, report_id: str | None = None, required: int = 2,
            seed_ids: set[str] | None = None) -> Outcome:
    out = Outcome()
    seed_ids = seed_ids or set()
    by_node: dict[str, list[Candidate]] = defaultdict(list)
    artifacts: list[Candidate] = []
    for c in candidates:
        if c.artifact:
            artifacts.append(c)
        else:
            by_node[c.node_id].append(c)

    with db.session() as s:
        # artifacts (fingerprints, certs, ASNs, ...) are facts about the node they hang off — always written
        for c in artifacts:
            _write_candidate(s, c, ctx.run_id, report_id, status="probable", ownership="operator_artifact", corroborating=[])
            out.artifacts += 1

        existing_nodes = {n.id: n for n in s.execute(select(db.Node).where(db.Node.id.in_(list(by_node.keys())))).scalars()} if by_node else {}
        existing_edges: dict[str, set[str]] = defaultdict(set)
        if by_node:
            for e in s.execute(select(db.Edge).where((db.Edge.src.in_(list(by_node.keys()))) | (db.Edge.dst.in_(list(by_node.keys()))))).scalars():
                for nid in (e.src, e.dst):
                    if nid in by_node:
                        existing_edges[nid].add(e.signal_class)
        held: dict[str, list[db.Lead]] = defaultdict(list)
        if by_node:
            for ld in s.execute(select(db.Lead).where(db.Lead.status == "held")).scalars():
                held[f"{ld.node_type}:{ld.value}"].append(ld)

        for nid, cands in by_node.items():
            first = cands[0]
            verdict, reason = benign.classify_candidate(first, ctx)
            if verdict == "benign" and nid not in seed_ids:
                out.benign.append((nid, reason))
                store.upsert_node(s, first.node_type, first.value, status="benign", ownership="benign", attrs={"benign_reason": reason})
                for c in cands:
                    _write_candidate(s, c, ctx.run_id, report_id, status="benign", ownership="benign", corroborating=[])
                continue
            usable = []
            for c in cands:
                if verdict == "shared" and c.signal_class in {"hosting", "dns", "scan"}:
                    out.discounted += 1
                    continue
                usable.append(c)
            if not usable:
                continue
            classes = {c.signal_class for c in usable}
            classes |= existing_edges.get(nid, set())
            classes |= {ld.signal_class for ld in held.get(nid, [])}
            strong = {c for c in classes if c not in WEAK_ONLY}
            n_indep = _independent(classes)
            already_known = nid in existing_nodes and existing_nodes[nid].status in {"seed", "confirmed", "probable", "reactivated"}
            corroborated = (n_indep >= required and strong) or already_known or nid in seed_ids
            if corroborated:
                ownership = "attacker_controlled" if first.node_type in {"ip", "ipv6", "domain", "url", "email"} else None
                for c in usable:
                    _write_candidate(s, c, ctx.run_id, report_id, status="probable", ownership=ownership, corroborating=sorted(classes))
                    out.written_edges += 1
                out.written_nodes.append(nid)
                for ld in held.get(nid, []):
                    ld.status = "promoted"
                    out.promoted_leads += 1
                    _write_candidate(
                        s,
                        Candidate(node_type=ld.node_type, value=ld.value, relation=ld.relation, signal_class=ld.signal_class,
                                  provider=ld.provider, worker=ld.worker, summary=ld.summary, via_node=ld.via_node, raw=ld.raw or {}),
                        ctx.run_id, report_id, status="probable", ownership=ownership, corroborating=sorted(classes),
                    )
            else:
                for c in usable:
                    existing = s.execute(
                        select(db.Lead).where(db.Lead.node_type == c.node_type, db.Lead.value == c.value, db.Lead.via_node == c.via_node, db.Lead.relation == c.relation)
                    ).scalar_one_or_none()
                    if existing:
                        existing.retests += 1
                        existing.last_seen = store.now()
                        existing.summary = c.summary
                        out.leads_retested += 1
                    else:
                        s.add(db.Lead(node_type=c.node_type, value=c.value, via_node=c.via_node, relation=c.relation, signal_class=c.signal_class,
                                      provider=c.provider, worker=c.worker, summary=c.summary, raw=c.raw, hypothesis_id=c.hypothesis_id,
                                      report_id=report_id, run_id=ctx.run_id))
                        out.leads_new += 1
    return out
