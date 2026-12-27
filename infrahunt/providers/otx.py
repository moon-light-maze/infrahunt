"""AlienVault OTX — passive DNS, pulses (report cross-references), URL lists (free key)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class OTX(Provider):
    name = "otx"
    base_url = "https://otx.alienvault.com/api/v1"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"X-OTX-API-KEY": self.key or ""}

    def _section(self, kind: str, value: str, section: str) -> dict[str, Any]:
        r = self.get(f"/indicators/{kind}/{value}/{section}")
        return (r.json() or {}) if r.ok else {}

    def passive_dns(self, kind: str, value: str) -> list[dict[str, Any]]:
        """kind: IPv4 | IPv6 | domain | hostname"""
        rows = self._section(kind, value, "passive_dns").get("passive_dns", []) or []
        return [
            {"domain": r.get("hostname"), "ip": r.get("address"), "rrtype": r.get("record_type"), "first_seen": r.get("first"), "last_seen": r.get("last"), "asn": r.get("asn")}
            for r in rows
        ]

    def pulses(self, kind: str, value: str, limit: int = 20) -> list[dict[str, Any]]:
        g = self._section(kind, value, "general")
        pulses = ((g.get("pulse_info") or {}).get("pulses") or [])[:limit]
        return [
            {"id": p.get("id"), "name": p.get("name"), "created": p.get("created"), "adversary": p.get("adversary"),
             "malware_families": [m.get("display_name") if isinstance(m, dict) else m for m in p.get("malware_families", []) or []],
             "references": p.get("references", [])[:5], "tags": p.get("tags", [])[:10]}
            for p in pulses
        ]

    def url_list(self, kind: str, value: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._section(kind, value, "url_list").get("url_list", []) or []
        return [{"url": r.get("url"), "date": r.get("date"), "hostname": r.get("hostname")} for r in rows[:limit]]

    def file(self, hash_value: str) -> dict[str, Any]:
        return self._section("file", hash_value, "general")
