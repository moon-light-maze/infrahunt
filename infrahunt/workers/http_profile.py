"""Redirector / HTTP profiling via urlscan.io: title, server, favicon/body resource hashes,
TLS issuer, and pivots to other hosts that share them. Wayback provides free page history.
"""
from __future__ import annotations

from urllib.parse import urlparse

from .base import Candidate, NodeRef, Worker


class HTTPProfileWorker(Worker):
    name = "http_profile"
    signal_class = "http"
    applies_to = {"ip", "ipv6", "domain", "url", "favicon_hash", "title"}
    technique = "Redirector fingerprinting"
    description = "The origin may be silent but its redirector answers; pivot on title, favicon/body hash, server header, TLS issuer."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        us = self.ctx.provider("urlscan")
        if us is not None and node.type in {"ip", "ipv6", "domain", "url"}:
            if node.type == "domain":
                rows = self.ctx.call("urlscan", us.by_domain, node.value) or []
            elif node.type in {"ip", "ipv6"}:
                rows = self.ctx.call("urlscan", us.by_ip, node.value) or []
            else:
                host = urlparse(node.value if "://" in node.value else "http://" + node.value).hostname or ""
                rows = self.ctx.call("urlscan", us.by_domain, host) if host else []
            titles: dict[str, int] = {}
            for r in (rows or [])[:40]:
                if r.get("title"):
                    titles[r["title"]] = titles.get(r["title"], 0) + 1
                if r.get("ip") and node.type == "domain":
                    out.append(self.cand(node, "ip", r["ip"], "resolves_to", provider="urlscan", sensor="scan", signal_class="dns",
                                         summary=f"urlscan observed {node.value} on {r['ip']}", raw=r, node_attrs={"asn": _asn(r.get('asn')), "as_name": r.get("asnname")}))
                if r.get("server"):
                    out.append(self.cand(node, "title", f"server:{r['server']}", "has_server_header", provider="urlscan", sensor="http",
                                         artifact=True, summary=f"{node.value} Server: {r['server']}", raw={}))
            for title, count in titles.items():
                if len(title) > 6:
                    out.append(self.cand(node, "title", f"title:{title}", "has_title", provider="urlscan", sensor="http",
                                         artifact=True, summary=f"HTTP title {title!r} (x{count})", raw={"count": count}))
        wb = self.ctx.provider("wayback")
        if wb is not None and node.type in {"domain", "url"}:
            host = node.value if node.type == "domain" else (urlparse(node.value if "://" in node.value else "http://" + node.value).hostname or "")
            caps = self.ctx.call("wayback", wb.captures, host) if host else []
            if caps:
                out.append(self.cand(node, "title", f"wayback:{host}:{len(caps)}", "has_page_history", provider="wayback", sensor="scan",
                                     artifact=True, summary=f"{len(caps)} archived captures of {host} (first {caps[0].get('timestamp','?')})", raw={"first": caps[0], "n": len(caps)}))
        return out


class FaviconTitlePivotWorker(Worker):
    name = "http_pivot"
    signal_class = "http"
    applies_to = {"favicon_hash", "title"}
    technique = "Redirector fingerprinting (favicon/title pivot)"
    description = "Pivot a distinctive favicon MD5 or page title across scan platforms to cluster an estate."

    def expand(self, node: NodeRef) -> list[Candidate]:
        out: list[Candidate] = []
        if node.type == "favicon_hash":
            for pname, method in (("censys", "by_favicon_md5"), ("netlas", "by_favicon_sha256")):
                prov = self.ctx.provider(pname)
                if prov is None:
                    continue
                for r in (self.ctx.call(pname, getattr(prov, method), node.value) or [])[:50]:
                    if r.get("ip"):
                        out.append(self.cand(node, "ip", r["ip"], "shares_favicon", provider=pname, sensor="scan", signal_class="http",
                                             summary=f"{r['ip']} serves the same favicon", raw=r, node_attrs={"asn": r.get("asn"), "as_name": r.get("as_name")}, reverse=True))
        if node.type == "title" and node.value.startswith("title:"):
            title = node.value.split(":", 1)[1]
            for pname in ("censys", "netlas"):
                prov = self.ctx.provider(pname)
                if prov is None:
                    continue
                rows = self.ctx.call(pname, prov.by_title, title) if hasattr(prov, "by_title") else []
                for r in (rows or [])[:50]:
                    if r.get("ip"):
                        out.append(self.cand(node, "ip", r["ip"], "shares_title", provider=pname, sensor="scan", signal_class="http",
                                             summary=f"{r['ip']} serves a page titled {title!r}", raw=r, node_attrs={"asn": r.get("asn"), "as_name": r.get("as_name")}, reverse=True))
        return out


def _asn(v):
    if v is None:
        return None
    s = str(v).upper()
    return s if s.startswith("AS") else f"AS{s}"
