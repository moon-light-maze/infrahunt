"""crt.sh — Certificate Transparency search (keyless)."""
from __future__ import annotations

from typing import Any

from .base import Provider


class CrtSh(Provider):
    name = "crtsh"
    base_url = "https://crt.sh"
    timeout_s = 60.0

    def _query(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        r = self.get("/", params={**params, "output": "json"})
        if not r.ok:
            return []
        data = r.json()
        return data if isinstance(data, list) else []

    def search_domain(self, domain: str, wildcard: bool = True, limit: int = 200) -> list[dict[str, Any]]:
        q = f"%.{domain}" if wildcard else domain
        rows = self._query({"q": q})
        # rows: id, issuer_ca_id, issuer_name, common_name, name_value, not_before, not_after, serial_number, entry_timestamp
        rows.sort(key=lambda r: r.get("not_before", ""), reverse=True)
        return rows[:limit]

    def search_identity(self, identity: str, limit: int = 200) -> list[dict[str, Any]]:
        """Exact identity match (CN or SAN) — good for pivoting on odd names."""
        return self._query({"q": identity})[:limit]

    def search_spki(self, spki_sha256: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._query({"spkisha256": spki_sha256})[:limit]

    def search_sha256(self, cert_sha256: str) -> list[dict[str, Any]]:
        return self._query({"q": cert_sha256})

    def search_org(self, org: str, limit: int = 200) -> list[dict[str, Any]]:
        return self._query({"O": org})[:limit]

    def cert_pem(self, crtsh_id: int | str) -> str | None:
        r = self.get("/", params={"d": str(crtsh_id)}, ttl_hours=24 * 30)
        return r.text if r.ok and "BEGIN CERTIFICATE" in r.text else None
