"""Mnemonic PassiveDNS — keyless passive DNS for domains and IPs."""
from __future__ import annotations

from typing import Any

from .base import Provider


class MnemonicPDNS(Provider):
    name = "mnemonic_pdns"
    base_url = "https://api.mnemonic.no/pdns/v3"

    def lookup(self, query: str, limit: int = 100) -> list[dict[str, Any]]:
        r = self.get(f"/{query}", params={"limit": limit})
        if not r.ok:
            return []
        data = r.json() or {}
        return list(data.get("data", []) or [])

    @staticmethod
    def normalize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            out.append(
                {
                    "query": row.get("query"),
                    "answer": row.get("answer"),
                    "rrtype": row.get("rrtype"),
                    "first_seen": row.get("firstSeenTimestamp"),
                    "last_seen": row.get("lastSeenTimestamp"),
                    "count": row.get("times"),
                }
            )
        return out
