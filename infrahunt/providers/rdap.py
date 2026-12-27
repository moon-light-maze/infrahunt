"""RDAP (via the rdap.org bootstrap redirector) — registrar, registration dates, nameservers."""
from __future__ import annotations

from typing import Any

from .base import Provider


class RDAP(Provider):
    name = "rdap"
    base_url = "https://rdap.org"
    cacheable_statuses = (200, 404)

    def domain(self, domain: str) -> dict[str, Any] | None:
        r = self.get(f"/domain/{domain}", headers={"Accept": "application/rdap+json, application/json"})
        return r.json() if r.ok else None

    def ip(self, ip: str) -> dict[str, Any] | None:
        r = self.get(f"/ip/{ip}", headers={"Accept": "application/rdap+json, application/json"})
        return r.json() if r.ok else None

    @staticmethod
    def summarize_domain(data: dict[str, Any] | None) -> dict[str, Any]:
        if not data:
            return {}
        out: dict[str, Any] = {"registrar": None, "registrar_iana_id": None, "created": None, "updated": None,
                               "expires": None, "nameservers": [], "status": data.get("status", []), "registrant_org": None}
        for ent in data.get("entities", []) or []:
            roles = [r.lower() for r in ent.get("roles", []) or []]
            fn = _vcard_field(ent, "fn")
            org = _vcard_field(ent, "org")
            if "registrar" in roles:
                out["registrar"] = fn or org
                for pid in ent.get("publicIds", []) or []:
                    if "iana" in (pid.get("type", "").lower()):
                        out["registrar_iana_id"] = pid.get("identifier")
            if "registrant" in roles:
                out["registrant_org"] = org or fn
        for ev in data.get("events", []) or []:
            action = (ev.get("eventAction") or "").lower()
            if action == "registration":
                out["created"] = ev.get("eventDate")
            elif action == "last changed":
                out["updated"] = ev.get("eventDate")
            elif action == "expiration":
                out["expires"] = ev.get("eventDate")
        out["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".") for ns in data.get("nameservers", []) or [] if ns.get("ldhName")})
        return out

    @staticmethod
    def summarize_ip(data: dict[str, Any] | None) -> dict[str, Any]:
        if not data:
            return {}
        return {
            "handle": data.get("handle"),
            "name": data.get("name"),
            "type": data.get("type"),
            "start": data.get("startAddress"),
            "end": data.get("endAddress"),
            "country": data.get("country"),
            "org": next((_vcard_field(e, "fn") for e in data.get("entities", []) or [] if _vcard_field(e, "fn")), None),
        }


def _vcard_field(entity: dict[str, Any], field: str) -> str | None:
    vc = entity.get("vcardArray")
    if not vc or len(vc) < 2:
        return None
    for item in vc[1]:
        if item and item[0] == field:
            val = item[3]
            return " ".join(val) if isinstance(val, list) else str(val)
    return None
