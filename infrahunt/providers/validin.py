"""Validin community tier — passive DNS history for domains and IPs."""
from __future__ import annotations

from typing import Any

from .base import Provider


class Validin(Provider):
    name = "validin"
    base_url = "https://app.validin.com/api/axon"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.key or ''}"}

    def _records(self, path: str) -> list[dict[str, Any]]:
        r = self.get(path)
        if not r.ok:
            return []
        data = (r.json() or {})
        records = (data.get("records") or {})
        out = []
        for rrtype, rows in records.items():
            for row in rows or []:
                out.append({"rrtype": rrtype, "key": row.get("key"), "value": row.get("value"), "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen")})
        return out

    def domain_history(self, domain: str) -> list[dict[str, Any]]:
        return self._records(f"/domain/dns/history/{domain}")

    def ip_history(self, ip: str) -> list[dict[str, Any]]:
        return self._records(f"/ip/dns/history/{ip}")
