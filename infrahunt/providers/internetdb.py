"""Shodan InternetDB — keyless per-IP summary: open ports, hostnames, CPEs, tags, vulns."""
from __future__ import annotations

from typing import Any

from .base import Provider


class InternetDB(Provider):
    name = "internetdb"
    base_url = "https://internetdb.shodan.io"

    def host(self, ip: str) -> dict[str, Any] | None:
        r = self.get(f"/{ip}")
        if r.status == 404:
            return None
        return r.json() if r.ok else None

    @staticmethod
    def port_profile(data: dict[str, Any] | None) -> str:
        if not data or not data.get("ports"):
            return ""
        return ",".join(str(p) for p in sorted(int(x) for x in data["ports"]))
