"""TLS server fingerprint pivots: JARM (from VT), certificate identity, and locally-computed
JA4X on any certificate the graph already holds. Optionally scan-platform search by JARM/cert.
"""
from __future__ import annotations

from ..fingerprints import ja4x as ja4xmod
from .base import Candidate, NodeRef, Worker


class TLSFingerprintWorker(Worker):
    name = "tls_fp"
    signal_class = "tls_fp"
    applies_to = {"ip", "ipv6", "domain", "jarm", "certificate", "ja4x"}
    technique = "TLS server fingerprinting (JARM / JA4S / JA4X)"
    description = "Keys on how a server negotiates TLS and how its certificate was generated — survives banner stripping and value randomisation."

    def expand(self, node: NodeRef) -> list[Candidate]:
        if node.type in {"ip", "ipv6", "domain"}:
            return self._enrich_and_seed(node)
        if node.type == "jarm":
            return self._pivot_jarm(node)
        if node.type in {"certificate", "ja4x"}:
            return self._pivot_cert(node)
        return []

    def _enrich_and_seed(self, node: NodeRef) -> list[Candidate]:
        """Pull the host's JARM + last cert from VT, emit fingerprint artifacts, compute JA4X."""
        out: list[Candidate] = []
        vt = self.ctx.provider("virustotal")
        info = None
        if vt is not None:
            info = self.ctx.call("virustotal", vt.ip if node.type in {"ip", "ipv6"} else vt.domain, node.value)
        if info:
            if info.get("jarm"):
                out.append(self.cand(node, "jarm", info["jarm"], "has_jarm", provider="virustotal", sensor="scan",
                                     artifact=True, summary=f"{node.value} JARM {info['jarm'][:16]}…", raw={"jarm": info["jarm"]}))
            if info.get("cert_sha256"):
                attrs = {"subject": info.get("cert_subject"), "issuer": info.get("cert_issuer"),
                         "san": info.get("cert_san"), "serial": info.get("cert_serial")}
                out.append(self.cand(node, "certificate", info["cert_sha256"], "presents_cert", provider="virustotal", sensor="scan",
                                     artifact=True, summary=f"{node.value} presents cert {info['cert_sha256'][:16]}…", raw=attrs, node_attrs=attrs))
                for san in (info.get("cert_san") or [])[:30]:
                    san = str(san).lower().lstrip("*.").rstrip(".")
                    if san and "." in san and san != node.value:
                        out.append(self.cand(node, "domain", san, "san_sibling", provider="virustotal", sensor="scan",
                                             signal_class="cert", summary=f"{san} is in the SAN of {node.value}'s certificate", raw={}, reverse=True))
        return out

    def _pivot_jarm(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        for pname, method in (("censys", "by_jarm"), ("netlas", "by_jarm")):
            prov = self.ctx.provider(pname)
            if prov is None:
                continue
            rows = self.ctx.call(pname, getattr(prov, method), node.value) or []
            for r in rows[:50]:
                ip = r.get("ip")
                if ip:
                    out.append(self.cand(node, "ip", ip, "shares_jarm", provider=pname, sensor="scan", signal_class="tls_fp",
                                         summary=f"{ip} presents the same JARM {node.value[:16]}…", raw=r,
                                         node_attrs={"asn": r.get("asn"), "as_name": r.get("as_name")}, reverse=True))
        return out

    def _pivot_cert(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        if node.type == "certificate":
            for pname, method in (("censys", "by_cert"), ("netlas", "by_cert")):
                prov = self.ctx.provider(pname)
                if prov is None:
                    continue
                rows = self.ctx.call(pname, getattr(prov, method), node.value) or []
                for r in rows[:50]:
                    ip = r.get("ip")
                    if ip:
                        out.append(self.cand(node, "ip", ip, "shares_cert", provider=pname, sensor="scan", signal_class="cert",
                                             summary=f"{ip} presents the same certificate {node.value[:16]}…", raw=r,
                                             node_attrs={"asn": r.get("asn"), "as_name": r.get("as_name")}, reverse=True))
        return out
