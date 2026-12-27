"""Burn detection: a hypothesis that stops returning hits while its actor stays visible
through other hypotheses marks a rotation. The burn record dates it and asks the narrow
question — of the nodes already held for this actor, which attributes changed and which
stayed constant? The stable attributes become the suggested next hypothesis.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from .. import db
from ..hypotheses import manager


def _actor_nodes(s, actor: str) -> list[db.Node]:
    actor_id = db.node_id("actor", actor)
    edges = s.execute(select(db.Edge).where(db.Edge.dst == actor_id, db.Edge.relation == "attributed_to")).scalars()
    nodes = []
    for e in edges:
        n = s.get(db.Node, e.src)
        if n:
            nodes.append(n)
    return nodes


def _attribute_profile(s, nodes: list[db.Node]) -> dict[str, Counter]:
    """What do this actor's nodes have in common right now?"""
    prof: dict[str, Counter] = {"asn": Counter(), "registrar": Counter(), "nameserver": Counter(),
                                "jarm": Counter(), "ja4x": Counter(), "port_profile": Counter(), "title": Counter()}
    for n in nodes:
        for e in s.execute(select(db.Edge).where(db.Edge.src == n.id)).scalars():
            dst = s.get(db.Node, e.dst)
            if dst and dst.type in prof:
                prof[dst.type][dst.value] += 1
        attrs = n.attrs or {}
        if attrs.get("asn"):
            prof["asn"][attrs["asn"]] += 1
    return prof


def detect(stale_days: int = 21) -> list[dict[str, Any]]:
    """Open a burn for each actor-scoped hypothesis with no corroborated hit in stale_days,
    while some other hypothesis for the same actor still hits."""
    now = datetime.now(timezone.utc)
    horizon = now - timedelta(days=stale_days)
    burns: list[dict[str, Any]] = []
    with db.session() as s:
        hyps = list(s.execute(select(db.Hypothesis).where(db.Hypothesis.active.is_(True), db.Hypothesis.actor.isnot(None))).scalars())
        by_actor: dict[str, list[db.Hypothesis]] = {}
        for h in hyps:
            by_actor.setdefault(h.actor, []).append(h)
        for actor, hs in by_actor.items():
            stats = {h.id: manager.precision(h.id) for h in hs}
            def _aware(dt):
                return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt
            alive = [hid for hid, st in stats.items() if st["last_hit_at"] and _aware(st["last_hit_at"]) >= horizon]
            if not alive:
                continue  # whole actor is quiet — dormancy, not a burn of one technique
            for h in hs:
                st = stats[h.id]
                last_hit = _aware(st["last_hit_at"])
                if st["runs"] == 0 or (last_hit and last_hit >= horizon):
                    continue
                existing = s.execute(select(db.Burn).where(db.Burn.hypothesis_id == h.id, db.Burn.status == "open")).scalar_one_or_none()
                if existing:
                    continue
                nodes = _actor_nodes(s, actor)
                prof = _attribute_profile(s, nodes)
                stable = {k: dict(c.most_common(3)) for k, c in prof.items() if c and c.most_common(1)[0][1] >= 2}
                suggestion = ""
                if stable:
                    keys = ", ".join(f"{k}={list(v.keys())[0]}" for k, v in stable.items())
                    suggestion = (f"Operator rotated whatever '{h.statement[:80]}' keyed on, but {len(nodes)} held nodes still share: {keys}. "
                                  f"Author a v{h.version + 1} hypothesis pivoting on those stable attributes.")
                b = db.Burn(hypothesis_id=h.id, actor=actor, last_hit_at=st["last_hit_at"],
                            changed_attributes={"stopped_hitting": h.statement}, stable_attributes=stable,
                            suggested_hypothesis=suggestion)
                s.add(b)
                burns.append({"hypothesis": h.id, "actor": actor, "last_hit": str(st["last_hit_at"]), "stable": stable, "suggestion": suggestion})
    return burns


def open_burns() -> list[db.Burn]:
    with db.session() as s:
        return list(s.execute(select(db.Burn).where(db.Burn.status == "open").order_by(db.Burn.detected_at.desc())).scalars())
