"""Netlas — scan data search on the community tier (~50 requests/day)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class Netlas(Provider):
    name = "netlas"
    base_url = "https://app.netlas.io/api"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"X-API-Key": self.key or ""}

    def responses(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        r = self.get("/responses/", params={"q": query, "source_type": "include", "fields": "ip,port,host,jarm,http.title,http.favicon.hash_sha256,certificate.fingerprint_sha256,geo.country,isp,last_updated"})
        if not r.ok:
            return []
        items = (r.json() or {}).get("items") or []
        out = []
        for it in items[:limit]:
            d = it.get("data", {}) or {}
            out.append(
                {
                    "ip": d.get("ip"),
                    "port": d.get("port"),
                    "host": d.get("host"),
                    "jarm": d.get("jarm"),
                    "title": (d.get("http") or {}).get("title"),
                    "favicon_sha256": ((d.get("http") or {}).get("favicon") or {}).get("hash_sha256"),
                    "cert_sha256": (d.get("certificate") or {}).get("fingerprint_sha256"),
                    "country": (d.get("geo") or {}).get("country"),
                    "isp": d.get("isp"),
                    "last_updated": d.get("last_updated"),
                }
            )
        return out

    def host(self, ip_or_domain: str) -> dict[str, Any] | None:
        r = self.get(f"/host/{ip_or_domain}/")
        return (r.json() or {}).get("data") if r.ok else None

    def by_jarm(self, jarm: str) -> list[dict[str, Any]]:
        return self.responses(f'jarm:"{jarm}"')

    def by_cert(self, sha256: str) -> list[dict[str, Any]]:
        return self.responses(f'certificate.fingerprint_sha256:"{sha256}"')

    def by_favicon_sha256(self, sha256: str) -> list[dict[str, Any]]:
        return self.responses(f'http.favicon.hash_sha256:"{sha256}"')
