"""Team Cymru IP->ASN mapping, queried over DNS-over-HTTPS (keyless, no dnspython needed)."""
from __future__ import annotations

import ipaddress
from typing import Any

from .base import Provider


class Cymru(Provider):
    name = "cymru"
    base_url = "https://cloudflare-dns.com/dns-query"

    def _txt(self, qname: str) -> list[str]:
        r = self.get(self.base_url, params={"name": qname, "type": "TXT"}, headers={"Accept": "application/dns-json"}, ttl_hours=24 * 14)
        if not r.ok:
            return []
        data = r.json() or {}
        out = []
        for ans in data.get("Answer", []) or []:
            txt = ans.get("data", "")
            out.append(txt.strip().strip('"'))
        return out

    def origin(self, ip: str) -> dict[str, Any] | None:
        """Return {asn, prefix, country, registry, allocated} for an IP."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4:
            rev = ".".join(reversed(ip.split(".")))
            qname = f"{rev}.origin.asn.cymru.com"
        else:
            nibbles = addr.exploded.replace(":", "")
            qname = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
        for txt in self._txt(qname):
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 5:
                asn = parts[0].split()[0]
                return {"asn": f"AS{asn}", "prefix": parts[1], "country": parts[2], "registry": parts[3], "allocated": parts[4]}
        return None

    def as_name(self, asn: str | int) -> dict[str, Any] | None:
        n = str(asn).upper().replace("AS", "")
        for txt in self._txt(f"AS{n}.asn.cymru.com"):
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 5:
                return {"asn": f"AS{n}", "country": parts[1], "registry": parts[2], "allocated": parts[3], "name": parts[4]}
        return None
