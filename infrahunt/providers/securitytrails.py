"""SecurityTrails free tier (50/month) — reserved for high-value passive DNS pivots."""
from __future__ import annotations

from typing import Any

from .base import Provider


class SecurityTrails(Provider):
    name = "securitytrails"
    base_url = "https://api.securitytrails.com/v1"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"APIKEY": self.key or ""}

    def a_history(self, domain: str) -> list[dict[str, Any]]:
        r = self.get(f"/history/{domain}/dns/a")
        if not r.ok:
            return []
        out = []
        for rec in (r.json() or {}).get("records", []) or []:
            for v in rec.get("values", []) or []:
                out.append({"domain": domain, "ip": v.get("ip"), "first_seen": rec.get("first_seen"), "last_seen": rec.get("last_seen")})
        return out

    def domains_on_ip(self, ip: str, limit: int = 100) -> list[str]:
        r = self.post("/domains/list", json_body={"filter": {"ipv4": ip}})
        if not r.ok:
            return []
        return [d.get("hostname") for d in (r.json() or {}).get("records", [])[:limit] if d.get("hostname")]

    def subdomains(self, domain: str, limit: int = 200) -> list[str]:
        r = self.get(f"/domain/{domain}/subdomains", params={"children_only": "false"})
        if not r.ok:
            return []
        return [f"{s}.{domain}" for s in (r.json() or {}).get("subdomains", [])[:limit]]
