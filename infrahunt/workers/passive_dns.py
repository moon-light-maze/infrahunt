"""Passive DNS pivoting: IP<->domain resolution history from databases (never touches the target)."""
from __future__ import annotations

from .base import Candidate, NodeRef, Worker


class PassiveDNSWorker(Worker):
    name = "passive_dns"
    signal_class = "dns"
    applies_to = {"ip", "ipv6", "domain"}
    technique = "Passive DNS pivoting"
    description = "Historical resolutions link an IP to every domain that pointed at it and vice-versa, surviving rotation."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        seen: set[tuple[str, str]] = set()

        def add(domain: str | None, ip: str | None, provider: str, meta: dict) -> None:
            domain = (domain or "").rstrip(".").lower()
            ip = (ip or "").strip()
            if node.type == "domain" and ip:
                key = ("ip", ip)
                if key in seen:
                    return
                seen.add(key)
                out.append(self.cand(node, "ip", ip, "resolves_to", provider=provider, sensor="passive_dns",
                                     summary=f"{node.value} resolved to {ip} ({provider})", raw=meta))
            elif node.type in {"ip", "ipv6"} and domain and "." in domain:
                key = ("domain", domain)
                if key in seen:
                    return
                seen.add(key)
                out.append(self.cand(node, "domain", domain, "resolved_from", provider=provider, sensor="passive_dns",
                                     summary=f"{domain} resolved to {node.value} ({provider})", raw=meta, reverse=True))

        # keyless first
        mn = self.ctx.provider("mnemonic_pdns")
        if mn is not None:
            rows = self.ctx.call("mnemonic_pdns", lambda: mn.normalize(mn.lookup(node.value))) or []
            for r in rows:
                if r.get("rrtype", "").lower() in {"a", "aaaa"}:
                    add(r.get("query"), r.get("answer"), "mnemonic_pdns", r)

        vt = self.ctx.provider("virustotal")
        if vt is not None:
            if node.type == "domain":
                for r in self.ctx.call("virustotal", vt.domain_resolutions, node.value) or []:
                    add(r.get("domain"), r.get("ip"), "virustotal", r)
                for sub in self.ctx.call("virustotal", vt.subdomains, node.value) or []:
                    d = (sub or "").lower().rstrip(".")
                    if d and d != node.value and ("domain", d) not in seen:
                        seen.add(("domain", d))
                        out.append(self.cand(node, "domain", d, "subdomain_of", provider="virustotal", sensor="passive_dns",
                                             summary=f"{d} is a known subdomain of {node.value}", raw={}, reverse=True))
            else:
                for r in self.ctx.call("virustotal", vt.ip_resolutions, node.value) or []:
                    add(r.get("domain"), r.get("ip"), "virustotal", r)

        otx = self.ctx.provider("otx")
        if otx is not None:
            kind = "domain" if node.type == "domain" else ("IPv6" if node.type == "ipv6" else "IPv4")
            for r in self.ctx.call("otx", otx.passive_dns, kind, node.value) or []:
                add(r.get("domain"), r.get("ip"), "otx", r)

        val = self.ctx.provider("validin")
        if val is not None:
            rows = self.ctx.call("validin", val.domain_history if node.type == "domain" else val.ip_history, node.value) or []
            for r in rows:
                if str(r.get("rrtype", "")).upper() in {"A", "AAAA"}:
                    if node.type == "domain":
                        add(node.value, r.get("value"), "validin", r)
                    else:
                        add(r.get("value"), node.value, "validin", r)

        return out
