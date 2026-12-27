"""urlscan.io search — redirector/HTTP profiling: title, server, IP/ASN, TLS issuer, resource hashes."""
from __future__ import annotations

from typing import Any

from .base import Provider


class URLScan(Provider):
    name = "urlscan"
    base_url = "https://urlscan.io/api/v1"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"API-Key": self.key or ""}

    def search(self, query: str, size: int = 50) -> list[dict[str, Any]]:
        r = self.get("/search/", params={"q": query, "size": size})
        if not r.ok:
            return []
        out = []
        for res in (r.json() or {}).get("results", []) or []:
            page = res.get("page", {}) or {}
            out.append(
                {
                    "result_id": res.get("_id"),
                    "time": (res.get("task") or {}).get("time"),
                    "url": page.get("url"),
                    "domain": page.get("domain"),
                    "ip": page.get("ip"),
                    "asn": page.get("asn"),
                    "asnname": page.get("asnname"),
                    "server": page.get("server"),
                    "title": page.get("title"),
                    "status": page.get("status"),
                    "tls_issuer": page.get("tlsIssuer"),
                    "tls_age_days": page.get("tlsAgeDays"),
                    "country": page.get("country"),
                }
            )
        return out

    def result(self, result_id: str) -> dict[str, Any] | None:
        r = self.get(f"/result/{result_id}/", ttl_hours=24 * 30)
        if not r.ok:
            return None
        d = r.json() or {}
        lists = d.get("lists", {}) or {}
        page = d.get("page", {}) or {}
        return {
            "hashes": lists.get("hashes", []),
            "ips": lists.get("ips", []),
            "domains": lists.get("domains", []),
            "servers": lists.get("servers", []),
            "certificates": [{"subject": c.get("subjectName"), "issuer": c.get("issuer"), "valid_from": c.get("validFrom"), "valid_to": c.get("validTo")} for c in lists.get("certificates", []) or []],
            "title": page.get("title"),
            "redirects": [
                {"from": req.get("request", {}).get("redirectResponse", {}).get("url"), "to": req.get("request", {}).get("request", {}).get("url")}
                for req in (d.get("data", {}) or {}).get("requests", []) or []
                if req.get("request", {}).get("redirectResponse")
            ][:10],
        }

    def by_domain(self, domain: str) -> list[dict[str, Any]]:
        return self.search(f"page.domain:{domain}")

    def by_ip(self, ip: str) -> list[dict[str, Any]]:
        return self.search(f"page.ip:{ip}")

    def by_hash(self, sha256: str) -> list[dict[str, Any]]:
        return self.search(f"hash:{sha256}")

    def by_title(self, title: str) -> list[dict[str, Any]]:
        safe = title.replace('"', '\\"')
        return self.search(f'page.title:"{safe}"')
