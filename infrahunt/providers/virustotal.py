"""VirusTotal public API v3 (4/min, 500/day) — JARM, HTTPS certificate, passive DNS relations."""
from __future__ import annotations

from typing import Any

from .base import Provider


class VirusTotal(Provider):
    name = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"
    requires_key = True

    def auth_headers(self) -> dict[str, str]:
        return {"x-apikey": self.key or ""}

    def _obj(self, path: str, **params: Any) -> dict[str, Any] | None:
        r = self.get(path, params=params or None)
        if not r.ok:
            return None
        return (r.json() or {}).get("data")

    def _list(self, path: str, limit: int = 40) -> list[dict[str, Any]]:
        r = self.get(path, params={"limit": limit})
        if not r.ok:
            return []
        return list((r.json() or {}).get("data", []) or [])

    def ip(self, ip: str) -> dict[str, Any] | None:
        d = self._obj(f"/ip_addresses/{ip}")
        if not d:
            return None
        a = d.get("attributes", {})
        cert = a.get("last_https_certificate") or {}
        return {
            "ip": ip,
            "jarm": a.get("jarm"),
            "asn": f"AS{a['asn']}" if a.get("asn") else None,
            "as_owner": a.get("as_owner"),
            "network": a.get("network"),
            "country": a.get("country"),
            "tags": a.get("tags", []),
            "malicious": (a.get("last_analysis_stats") or {}).get("malicious", 0),
            "cert_sha256": cert.get("thumbprint_sha256"),
            "cert_subject": cert.get("subject"),
            "cert_issuer": cert.get("issuer"),
            "cert_san": (cert.get("extensions") or {}).get("subject_alternative_name", []),
            "cert_not_before": (cert.get("validity") or {}).get("not_before"),
            "cert_not_after": (cert.get("validity") or {}).get("not_after"),
            "cert_serial": cert.get("serial_number"),
        }

    def domain(self, domain: str) -> dict[str, Any] | None:
        d = self._obj(f"/domains/{domain}")
        if not d:
            return None
        a = d.get("attributes", {})
        cert = a.get("last_https_certificate") or {}
        return {
            "domain": domain,
            "jarm": a.get("jarm"),
            "registrar": a.get("registrar"),
            "creation_date": a.get("creation_date"),
            "tags": a.get("tags", []),
            "malicious": (a.get("last_analysis_stats") or {}).get("malicious", 0),
            "categories": a.get("categories", {}),
            "dns_records": a.get("last_dns_records", []),
            "cert_sha256": cert.get("thumbprint_sha256"),
            "cert_subject": cert.get("subject"),
            "cert_issuer": cert.get("issuer"),
            "cert_san": (cert.get("extensions") or {}).get("subject_alternative_name", []),
        }

    def ip_resolutions(self, ip: str, limit: int = 40) -> list[dict[str, Any]]:
        rows = self._list(f"/ip_addresses/{ip}/resolutions", limit)
        return [{"domain": r["attributes"].get("host_name"), "ip": ip, "date": r["attributes"].get("date")} for r in rows if r.get("attributes")]

    def domain_resolutions(self, domain: str, limit: int = 40) -> list[dict[str, Any]]:
        rows = self._list(f"/domains/{domain}/resolutions", limit)
        return [{"domain": domain, "ip": r["attributes"].get("ip_address"), "date": r["attributes"].get("date")} for r in rows if r.get("attributes")]

    def subdomains(self, domain: str, limit: int = 40) -> list[str]:
        rows = self._list(f"/domains/{domain}/subdomains", limit)
        return [r.get("id") for r in rows if r.get("id")]

    def file(self, hash_value: str) -> dict[str, Any] | None:
        d = self._obj(f"/files/{hash_value}")
        if not d:
            return None
        a = d.get("attributes", {})
        return {
            "sha256": a.get("sha256"),
            "names": a.get("names", [])[:10],
            "type": a.get("type_description"),
            "malicious": (a.get("last_analysis_stats") or {}).get("malicious", 0),
            "tags": a.get("tags", []),
            "threat_label": ((a.get("popular_threat_classification") or {}).get("suggested_threat_label")),
        }

    def file_contacted(self, hash_value: str, kind: str = "domains", limit: int = 40) -> list[str]:
        rows = self._list(f"/files/{hash_value}/contacted_{kind}", limit)
        return [r.get("id") for r in rows if r.get("id")]
