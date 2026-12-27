"""RIPEstat Data API — network info, AS overview, announced prefixes, abuse contacts (keyless)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class RIPEstat(Provider):
    name = "ripestat"
    base_url = "https://stat.ripe.net/data"

    def _data(self, call: str, resource: str, **params: Any) -> dict[str, Any]:
        r = self.get(f"/{call}/data.json", params={"resource": resource, "sourceapp": "infrahunt", **params})
        if not r.ok:
            return {}
        return (r.json() or {}).get("data", {}) or {}

    def network_info(self, ip: str) -> dict[str, Any]:
        d = self._data("network-info", ip)
        return {"asns": [f"AS{a}" for a in d.get("asns", [])], "prefix": d.get("prefix")}

    def as_overview(self, asn: str) -> dict[str, Any]:
        d = self._data("as-overview", asn)
        return {"asn": asn, "holder": d.get("holder"), "announced": d.get("announced"), "type": d.get("type")}

    def announced_prefixes(self, asn: str, limit: int = 500) -> list[str]:
        d = self._data("announced-prefixes", asn)
        return [p.get("prefix") for p in d.get("prefixes", [])[:limit] if p.get("prefix")]

    def abuse_contacts(self, resource: str) -> list[str]:
        d = self._data("abuse-contact-finder", resource)
        return list(d.get("abuse_contacts", []) or [])

    def prefix_overview(self, prefix_or_ip: str) -> dict[str, Any]:
        d = self._data("prefix-overview", prefix_or_ip)
        return {"prefix": d.get("resource"), "asns": [{"asn": f"AS{a.get('asn')}", "holder": a.get("holder")} for a in d.get("asns", [])]}
