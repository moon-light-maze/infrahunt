"""Scanner / benign / shared-infrastructure classification.

Research scanners and commodity shared hosting are the dominant false-positive source
at scale. This step runs before corroboration. It never deletes anything: benign
candidates are recorded as benign_reference so the graph explains why a hit was excluded,
and hosting-neighbourhood signals on CDN/hyperscaler ASNs are discounted rather than
counted as evidence.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Any

import yaml

from .. import config
from ..workers.base import Candidate, RunContext


@lru_cache(maxsize=1)
def lists() -> dict[str, Any]:
    p = config.CONFIG_DIR / "benign" / "benign.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {}
    nets = []
    for cidr in data.get("scanner_cidrs", []) or []:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return {
        "scanner_nets": nets,
        "shared_asns": {str(a).upper().replace("ASN", "AS") for a in data.get("shared_hosting_asns", []) or []},
        "scanner_asns": {str(a).upper() for a in data.get("scanner_asns", []) or []},
        "benign_domains": {d.lower() for d in data.get("benign_domains", []) or []},
        "benign_suffixes": tuple(s.lower() for s in data.get("benign_suffixes", []) or []),
        "residential_keywords": [k.lower() for k in data.get("residential_keywords", []) or []],
        "hosting_keywords": [k.lower() for k in data.get("hosting_keywords", []) or []],
    }


@lru_cache(maxsize=1)
def tranco() -> set[str]:
    p = config.ALIASES_DIR / "tranco.txt"
    if not p.exists():
        return set()
    return {line.strip().lower() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()}


def registrable(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def is_shared_asn(asn: str | None) -> bool:
    return bool(asn) and asn.upper() in lists()["shared_asns"]


def asn_kind(as_name: str | None) -> str:
    """residential | hosting | unknown from the AS holder name."""
    if not as_name:
        return "unknown"
    n = as_name.lower()
    if any(k in n for k in lists()["hosting_keywords"]):
        return "hosting"
    if any(k in n for k in lists()["residential_keywords"]):
        return "residential"
    return "unknown"


def classify_ip(ip: str, ctx: RunContext | None = None, asn: str | None = None) -> tuple[str, str]:
    """Return (verdict, reason): benign | shared | unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "benign", "not an IP"
    if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast or addr.is_link_local:
        return "benign", "non-routable address"
    for net in lists()["scanner_nets"]:
        if addr in net:
            return "benign", f"known research-scanner range {net}"
    if asn and asn.upper() in lists()["scanner_asns"]:
        return "benign", f"scanner ASN {asn}"
    if ctx is not None:
        gn = ctx.provider("greynoise")
        if gn is not None:
            info = ctx.call("greynoise", gn.ip, ip)
            if info:
                if info.get("riot"):
                    return "benign", f"GreyNoise RIOT: common business service ({info.get('name')})"
                if info.get("noise") and info.get("classification") == "benign":
                    return "benign", f"GreyNoise benign scanner ({info.get('name')})"
    if is_shared_asn(asn):
        return "shared", f"shared CDN/hyperscaler ASN {asn}"
    return "unknown", ""


def classify_domain(domain: str) -> tuple[str, str]:
    d = domain.lower().strip(".")
    reg = registrable(d)
    L = lists()
    if d in L["benign_domains"] or reg in L["benign_domains"]:
        return "benign", "allow-listed reference/vendor domain"
    if d.endswith(L["benign_suffixes"]):
        return "shared", "shared platform suffix (tenant, not owner)"
    t = tranco()
    if t and (reg in t or d in t):
        return "shared", "popular domain (Tranco top list)"
    return "unknown", ""


def classify_candidate(c: Candidate, ctx: RunContext | None = None) -> tuple[str, str]:
    """benign -> record as benign_reference; shared -> hosting/dns signal discounted; unknown -> proceed."""
    if c.artifact:
        return "unknown", ""
    if c.node_type in {"ip", "ipv6"}:
        return classify_ip(c.value, ctx, asn=c.node_attrs.get("asn"))
    if c.node_type == "domain":
        return classify_domain(c.value)
    if c.node_type == "url":
        from urllib.parse import urlparse

        host = urlparse(c.value if "://" in c.value else "http://" + c.value).hostname or ""
        return classify_domain(host) if host else ("benign", "no host")
    return "unknown", ""
