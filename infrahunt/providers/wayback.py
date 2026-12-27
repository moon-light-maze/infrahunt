"""Internet Archive CDX API — historical page captures for redirectors (keyless)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class Wayback(Provider):
    name = "wayback"
    base_url = "https://web.archive.org"
    timeout_s = 60.0

    def captures(self, host: str, limit: int = 50) -> list[dict[str, Any]]:
        r = self.get(
            "/cdx/search/cdx",
            params={"url": host, "output": "json", "fl": "timestamp,original,statuscode,mimetype,digest", "collapse": "digest", "limit": limit},
            ttl_hours=24 * 7,
        )
        if not r.ok:
            return []
        rows = r.json()
        if not rows or not isinstance(rows, list) or len(rows) < 2:
            return []
        header, body = rows[0], rows[1:]
        return [dict(zip(header, row)) for row in body]
