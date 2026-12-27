"""GreyNoise Community API — is this IP a known internet scanner / benign service?"""
from __future__ import annotations

from typing import Any

from .base import Provider


class GreyNoise(Provider):
    name = "greynoise"
    base_url = "https://api.greynoise.io/v3/community"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"key": self.key or ""}

    def ip(self, ip: str) -> dict[str, Any] | None:
        r = self.get(f"/{ip}")
        if r.status == 404:
            return {"ip": ip, "noise": False, "riot": False, "classification": "unknown", "name": None}
        if not r.ok:
            return None
        d = r.json() or {}
        return {"ip": ip, "noise": bool(d.get("noise")), "riot": bool(d.get("riot")), "classification": d.get("classification"), "name": d.get("name"), "last_seen": d.get("last_seen")}
