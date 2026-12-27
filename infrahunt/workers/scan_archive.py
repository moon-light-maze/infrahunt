"""Scan data: open-port profile from Shodan InternetDB (keyless), plus scan-platform host
lookups. Emits a port-profile artifact usable as a corroborating signal within an ASN scope,
and diffs against the last profile stored in the graph.
"""
from __future__ import annotations

from sqlalchemy import select

from .. import db
from ..providers.internetdb import InternetDB
from .base import Candidate, NodeRef, Worker


class ScanArchiveWorker(Worker):
    name = "scan_archive"
    signal_class = "scan"
    applies_to = {"ip", "ipv6"}
    technique = "Historical / current scan state"
    description = "Open-port and banner profile per IP; the local graph accretes into the historical archive free tiers lack."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        idb = self.ctx.provider("internetdb")
        if idb is not None:
            data = self.ctx.call("internetdb", idb.host, node.value)
            if data:
                profile = InternetDB.port_profile(data)
                if profile:
                    out.append(self.cand(node, "port_profile", profile, "has_port_profile", provider="internetdb", sensor="scan",
                                         artifact=True, summary=f"{node.value} open ports: {profile}", raw=data))
                    prev = self._previous_profile(node.id)
                    if prev and prev != profile:
                        out.append(self.cand(node, "title", f"portdiff:{node.value}", "port_profile_changed", provider="internetdb",
                                             sensor="scan", artifact=True, summary=f"Port profile of {node.value} changed: {prev} -> {profile}", raw={"was": prev, "now": profile}))
                for host in data.get("hostnames", []) or []:
                    host = str(host).lower().rstrip(".")
                    if host and "." in host:
                        out.append(self.cand(node, "domain", host, "resolved_from", provider="internetdb", sensor="scan", signal_class="dns",
                                             summary=f"{host} is a current PTR/hostname of {node.value}", raw={}, reverse=True))
                for cpe in (data.get("cpes", []) or [])[:20]:
                    out.append(self.cand(node, "title", f"cpe:{cpe}", "runs_software", provider="internetdb", sensor="scan",
                                         artifact=True, summary=f"{node.value} runs {cpe}", raw={}))
        return out

    def _previous_profile(self, node_id: str) -> str | None:
        with db.session() as s:
            edge = s.execute(
                select(db.Edge).where(db.Edge.src == node_id, db.Edge.relation == "has_port_profile").order_by(db.Edge.last_seen.desc())
            ).scalars().first()
            if edge:
                return s.get(db.Node, edge.dst).value if s.get(db.Node, edge.dst) else None
        return None
