"""abuse.ch ThreatFox — IOCs tagged by malware family / C2 framework (free Auth-Key)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class ThreatFox(Provider):
    name = "threatfox"
    base_url = "https://threatfox-api.abuse.ch/api/v1/"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"Auth-Key": self.key or ""}

    def _post(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        r = self.post("", json_body=body)
        if not r.ok:
            return []
        data = r.json() or {}
        if data.get("query_status") != "ok":
            return []
        rows = data.get("data") or []
        return rows if isinstance(rows, list) else []

    def search_ioc(self, value: str) -> list[dict[str, Any]]:
        return self._post({"query": "search_ioc", "search_term": value})

    def search_hash(self, hash_value: str) -> list[dict[str, Any]]:
        return self._post({"query": "search_hash", "hash": hash_value})

    def by_malware(self, malware: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._post({"query": "malwareinfo", "malware": malware, "limit": limit})

    def by_tag(self, tag: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._post({"query": "taginfo", "tag": tag, "limit": limit})
