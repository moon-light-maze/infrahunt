"""ASN / hosting-neighbourhood clustering. Coarse on its own; used mainly to scope other
workers and as a (discounted) corroborating signal. Team Cymru + RIPEstat, both keyless.
"""
from __future__ import annotations

from ..filter import benign as benignmod
from .base import Candidate, NodeRef, Worker


class ASNClusterWorker(Worker):
    name = "asn_cluster"
    signal_class = "hosting"
    applies_to = {"ip", "ipv6"}
    technique = "ASN / hosting-provider clustering"
    description = "Places a host in its network neighbourhood; guilt-by-neighbourhood, so weighted low and used to scope other pivots."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        asn = None
        as_name = None
        cymru = self.ctx.provider("cymru")
        if cymru is not None:
            origin = self.ctx.call("cymru", cymru.origin, node.value)
            if origin:
                asn = origin.get("asn")
                info = self.ctx.call("cymru", cymru.as_name, asn) if asn else None
                as_name = info.get("name") if info else None
        if asn is None:
            rs = self.ctx.provider("ripestat")
            if rs is not None:
                ni = self.ctx.call("ripestat", rs.network_info, node.value)
                if ni and ni.get("asns"):
                    asn = ni["asns"][0]
                    ov = self.ctx.call("ripestat", rs.as_overview, asn)
                    as_name = ov.get("holder") if ov else None
        if asn:
            kind = benignmod.asn_kind(as_name)
            out.append(self.cand(node, "asn", asn, "hosted_in", provider="cymru", sensor="registration", signal_class="hosting",
                                 artifact=True, summary=f"{node.value} is in {asn} ({as_name or '?'}; {kind})",
                                 raw={"as_name": as_name, "kind": kind}, node_attrs={"as_name": as_name, "kind": kind}))
            # write asn onto the ip node so ownership/benign classifiers can read it
            out.append(self.cand(node, node.type, node.value, "self_asn", provider="cymru", sensor="registration", signal_class="hosting",
                                 artifact=True, summary=f"ASN annotation for {node.value}", raw={}, node_attrs={"asn": asn, "as_name": as_name, "asn_kind": kind}))
        return out
