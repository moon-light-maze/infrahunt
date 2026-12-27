"""ORKL — open CTI report library (keyless). Used for cross-report overlap on an indicator or actor."""
from __future__ import annotations

from typing import Any

from .base import Provider


class ORKL(Provider):
    name = "orkl"
    base_url = "https://orkl.eu/api/v1"

    def search(self, term: str, limit: int = 20) -> list[dict[str, Any]]:
        r = self.get("/library/search", params={"query": term, "full": "false"})
        if not r.ok:
            return []
        data = r.json() or {}
        rows = data.get("data") or []
        out = []
        for row in rows[:limit]:
            out.append(
                {
                    "id": row.get("id"),
                    "title": row.get("title"),
                    "created": row.get("created_at"),
                    "authors": row.get("authors"),
                    "sources": [s.get("name") for s in row.get("sources", []) or [] if isinstance(s, dict)],
                    "threat_actors": [t.get("main_name") for t in row.get("threat_actors", []) or [] if isinstance(t, dict)],
                    "references": row.get("references") or [],
                }
            )
        return out

    def threat_actor(self, name: str) -> list[dict[str, Any]]:
        r = self.get("/ta/entries", params={"limit": 50, "order_by": "created_at", "order": "desc"})
        if not r.ok:
            return []
        rows = (r.json() or {}).get("data") or []
        lname = name.lower()
        return [t for t in rows if lname in (t.get("main_name", "") or "").lower() or any(lname in a.lower() for a in t.get("aliases", []) or [])]
