"""Framework default signatures: match known JARM/JA3S/JA4 values, default certs and ports of
Cobalt Strike, Sliver, Havoc, Mythic, Brute Ratel from a local signature file, and flag a node
that already carries one. Also queries ThreatFox by family for known-bad IOCs to pivot on.
"""
from __future__ import annotations

import yaml

from .. import config
from .base import Candidate, NodeRef, Worker


def load_signatures() -> dict:
    p = config.CONFIG_DIR / "signatures" / "frameworks.yaml"
    return yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {"frameworks": []}


class FrameworkDefaultsWorker(Worker):
    name = "framework_defaults"
    signal_class = "framework"
    applies_to = {"jarm", "ja4s", "port_profile", "certificate", "actor", "domain", "ip", "ipv6"}
    technique = "Framework default signatures"
    description = "Flags documented C2-framework defaults (Cobalt Strike, Sliver, Havoc, Mythic, Brute Ratel) — the careless tier."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        sigs = load_signatures().get("frameworks", [])
        val = node.value.lower()
        for fw in sigs:
            hit = None
            if node.type == "jarm" and val in {j.lower() for j in fw.get("jarm", [])}:
                hit = "JARM"
            elif node.type == "ja4s" and val in {j.lower() for j in fw.get("ja4s", [])}:
                hit = "JA4S"
            elif node.type == "port_profile":
                ports = set(node.value.split(","))
                if ports & {str(p) for p in fw.get("default_ports", [])}:
                    hit = "default port"
            if hit:
                out.append(self.cand(node, "malware_family", fw["name"], "matches_framework_default", provider="local_signatures",
                                     sensor="computed", signal_class="framework", artifact=True,
                                     summary=f"{node.value} matches {fw['name']} default ({hit})", raw={"reference": fw.get("reference")}))
        # ThreatFox: if this is an actor/family node, pull tagged IOCs to seed further pivots
        tf = self.ctx.provider("threatfox")
        if tf is not None and node.type in {"actor", "domain", "ip", "ipv6"}:
            rows = self.ctx.call("threatfox", tf.search_ioc, node.value) if node.type != "actor" else self.ctx.call("threatfox", tf.by_malware, node.value)
            for r in (rows or [])[:40]:
                ioc = r.get("ioc", "")
                itype = r.get("ioc_type", "")
                fam = r.get("malware_printable") or r.get("malware")
                if itype in {"ip:port", "ip"}:
                    ip = ioc.split(":")[0]
                    out.append(self.cand(node, "ip", ip, "threatfox_ioc", provider="threatfox", sensor="aggregator", signal_class="aggregator",
                                         summary=f"ThreatFox lists {ip} as {fam} C2", raw=r, reverse=(node.type == "actor")))
                elif itype in {"domain"}:
                    out.append(self.cand(node, "domain", ioc.lower(), "threatfox_ioc", provider="threatfox", sensor="aggregator", signal_class="aggregator",
                                         summary=f"ThreatFox lists {ioc} as {fam} C2", raw=r, reverse=(node.type == "actor")))
        return out
