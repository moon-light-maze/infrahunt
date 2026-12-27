"""Registration-pattern clustering via RDAP (keyless): registrar, creation date, nameservers.
Nameserver pairs and registrar+creation-burst are operator-level pivots that rotate slowly.
"""
from __future__ import annotations

from ..providers.rdap import RDAP as RDAPProvider
from .base import Candidate, NodeRef, Worker


class RegistrationWorker(Worker):
    name = "registration"
    signal_class = "registration"
    applies_to = {"domain"}
    technique = "Registrar / nameserver / creation-date clustering"
    description = "RDAP registrar, registration date and nameserver pairs — slow-changing operator habits."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        rdap = self.ctx.provider("rdap")
        if rdap is None:
            return out
        data = self.ctx.call("rdap", rdap.domain, node.value)
        summary = RDAPProvider.summarize_domain(data) if data else {}
        if summary.get("registrar"):
            out.append(self.cand(node, "registrar", summary["registrar"], "registered_via", provider="rdap", sensor="registration",
                                 artifact=True, summary=f"{node.value} registered via {summary['registrar']}",
                                 raw={"created": summary.get("created"), "iana": summary.get("registrar_iana_id")}))
        for ns in summary.get("nameservers", []) or []:
            out.append(self.cand(node, "nameserver", ns, "uses_nameserver", provider="rdap", sensor="registration",
                                 artifact=True, summary=f"{node.value} uses nameserver {ns}", raw={}))
        if summary.get("created"):
            out.append(self.cand(node, node.type, node.value, "self_registration", provider="rdap", sensor="registration",
                                 artifact=True, summary=f"registration annotation for {node.value}", raw={},
                                 node_attrs={"created": summary.get("created"), "registrar": summary.get("registrar"),
                                             "registrant_org": summary.get("registrant_org")}))
        return out
