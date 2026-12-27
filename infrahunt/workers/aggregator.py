"""Cross-report overlap (ORKL + OTX pulses): does this indicator/actor appear in other
published reporting? A weak-only signal — it contextualises, it does not corroborate alone —
but it is how newly discovered infrastructure gets linked back to (or distinguished from)
the input reports' actor.
"""
from __future__ import annotations

from .base import Candidate, NodeRef, Worker


class AggregatorWorker(Worker):
    name = "aggregator"
    signal_class = "aggregator"
    applies_to = {"ip", "ipv6", "domain", "url", "sha256", "actor"}
    technique = "Cross-report overlap"
    description = "Links a node to other public reporting that mentions it (ORKL, OTX pulses) — context, not standalone corroboration."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        otx = self.ctx.provider("otx")
        if otx is not None and node.type in {"ip", "ipv6", "domain", "url", "sha256"}:
            kind = {"ip": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url", "sha256": "file"}[node.type]
            for p in self.ctx.call("otx", otx.pulses, kind, node.value) or []:
                label = p.get("name", "pulse")
                adv = p.get("adversary") or (p.get("malware_families") or [None])[0]
                out.append(self.cand(node, "pulse", str(p.get("id")), "seen_in_pulse", provider="otx", sensor="aggregator",
                                     artifact=True, summary=f"OTX pulse: {label}" + (f" (adversary/family: {adv})" if adv else ""),
                                     raw=p, node_attrs={"name": label, "adversary": adv, "references": p.get("references")}))
        orkl = self.ctx.provider("orkl")
        if orkl is not None and node.type in {"domain", "actor"}:
            term = node.value.lower()
            rows = self.ctx.call("orkl", orkl.search, term) or []
            # ORKL search is fuzzy; require the term to actually appear in the row, cap the take
            rows = [r for r in rows if term in str(r).lower()][:8]
            for r in rows:
                out.append(self.cand(node, "orkl_report", str(r.get("id")), "mentioned_in_report", provider="orkl", sensor="aggregator",
                                     artifact=True, summary=f"ORKL report: {r.get('title')}", raw=r,
                                     node_attrs={"title": r.get("title"), "actors": r.get("threat_actors"), "sources": r.get("sources")}))
        return out
