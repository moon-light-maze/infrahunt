"""Censys host search — fingerprint (JARM/cert/favicon) pivots on the Community tier.

Supports the legacy Search API v2 (CENSYS_API_ID + CENSYS_API_SECRET, basic auth) and the
Platform API (CENSYS_API_TOKEN bearer, optional CENSYS_ORG_ID). Field names below use the
v2 host schema; adjust `FIELDS` if your tier speaks the newer platform schema.
"""
from __future__ import annotations

import os
from typing import Any

from .base import Provider

FIELDS = {
    "jarm": "services.jarm.fingerprint",
    "cert_sha256": "services.tls.certificates.leaf_data.fingerprint",
    "favicon_md5": "services.http.response.favicons.md5_hash",
    "title": "services.http.response.html_title",
    "body_hash": "services.http.response.body_hash",
    "asn": "autonomous_system.asn",
    "ja4s": "services.tls.ja4s",
    "ja3s": "services.tls.ja3s",
}


class Censys(Provider):
    name = "censys"
    requires_key = True

    def __init__(self) -> None:
        super().__init__()
        self.api_id = os.environ.get("CENSYS_API_ID")
        self.api_secret = os.environ.get("CENSYS_API_SECRET")
        self.org_id = os.environ.get("CENSYS_ORG_ID")
        self.legacy = bool(self.api_id and self.api_secret)
        self.base_url = "https://search.censys.io/api/v2" if self.legacy else "https://api.platform.censys.io/v3"

    def available(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled in providers.yaml"
        if not (self.key or self.legacy):
            return False, "missing key (CENSYS_API_TOKEN or CENSYS_API_ID/SECRET)"
        return True, "ok"

    def assert_available(self) -> None:
        ok, why = self.available()
        if not ok:
            from ..budget.ledger import MissingKey

            raise MissingKey(self.name, "CENSYS_API_TOKEN")

    def auth_headers(self) -> dict[str, str]:
        if self.legacy:
            import base64

            tok = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
            return {"Authorization": f"Basic {tok}"}
        h = {"Authorization": f"Bearer {self.key}"}
        if self.org_id:
            h["X-Organization-ID"] = self.org_id
        return h

    def search_hosts(self, query: str, per_page: int = 50) -> list[dict[str, Any]]:
        if self.legacy:
            r = self.get("/hosts/search", params={"q": query, "per_page": per_page, "virtual_hosts": "INCLUDE"})
            if not r.ok:
                return []
            hits = ((r.json() or {}).get("result") or {}).get("hits") or []
            return [self._norm_v2(h) for h in hits]
        r = self.post("/global/search/query", json_body={"query": query, "page_size": per_page})
        if not r.ok:
            return []
        hits = ((r.json() or {}).get("result") or {}).get("hits") or []
        return [self._norm_platform(h) for h in hits]

    @staticmethod
    def _norm_v2(h: dict[str, Any]) -> dict[str, Any]:
        asys = h.get("autonomous_system") or {}
        return {
            "ip": h.get("ip"),
            "asn": f"AS{asys['asn']}" if asys.get("asn") else None,
            "as_name": asys.get("name"),
            "country": (h.get("location") or {}).get("country"),
            "ports": sorted({s.get("port") for s in h.get("services", []) or [] if s.get("port")}),
            "names": h.get("dns", {}).get("names", []) if isinstance(h.get("dns"), dict) else [],
            "last_updated": h.get("last_updated_at"),
            "raw": h,
        }

    @staticmethod
    def _norm_platform(h: dict[str, Any]) -> dict[str, Any]:
        host = h.get("host_v1") or h.get("host") or h
        asys = host.get("autonomous_system") or {}
        return {
            "ip": host.get("ip"),
            "asn": f"AS{asys['asn']}" if asys.get("asn") else None,
            "as_name": asys.get("name"),
            "country": (host.get("location") or {}).get("country"),
            "ports": sorted({s.get("port") for s in host.get("services", []) or [] if s.get("port")}),
            "names": host.get("dns", {}).get("names", []) if isinstance(host.get("dns"), dict) else [],
            "last_updated": host.get("last_updated_at"),
            "raw": h,
        }

    # convenience builders
    def by_jarm(self, jarm: str) -> list[dict[str, Any]]:
        return self.search_hosts(f'{FIELDS["jarm"]}: "{jarm}"')

    def by_cert(self, sha256: str) -> list[dict[str, Any]]:
        return self.search_hosts(f'{FIELDS["cert_sha256"]}: "{sha256}"')

    def by_favicon_md5(self, md5: str) -> list[dict[str, Any]]:
        return self.search_hosts(f'{FIELDS["favicon_md5"]}: "{md5}"')

    def by_title(self, title: str, asn: str | None = None) -> list[dict[str, Any]]:
        q = f'{FIELDS["title"]}: "{title}"'
        if asn:
            q += f' and {FIELDS["asn"]}: {asn.upper().replace("AS", "")}'
        return self.search_hosts(q)
