"""Deterministic candidate extraction.

Produces data/candidates/<report-id>.json: every indicator-shaped string in the
report with surrounding context, the section it appeared under, whether it was
defanged, and machine hints (private range, looks like a filename, author
contact, ...). Claude Code's /triage-iocs skill reasons over this file and
writes the seed file; nothing here decides what is malicious.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import iocextract
from ioc_finder import find_iocs

from .. import config, db
from ..sources import aliases, registry
from . import patterns

CONTEXT_CHARS = 300

VENDOR_DOMAINS = {
    "paloaltonetworks.com", "unit42.paloaltonetworks.com", "mandiant.com", "google.com", "microsoft.com",
    "cisco.com", "talosintelligence.com", "kaspersky.com", "securelist.com", "eset.com", "welivesecurity.com",
    "sentinelone.com", "checkpoint.com", "trendmicro.com", "elastic.co", "proofpoint.com", "crowdstrike.com",
    "zscaler.com", "fortinet.com", "recordedfuture.com", "sekoia.io", "volexity.com", "group-ib.com",
    "harfanglab.io", "cyble.com", "intrinsec.com", "lumen.com", "team-cymru.com", "censys.io", "censys.com",
    "hunt.io", "silentpush.com", "domaintools.com", "infoblox.com", "bitsight.com", "spur.us", "synthient.com",
    "validin.com", "virustotal.com", "shodan.io", "urlscan.io", "crt.sh", "github.com", "twitter.com", "x.com",
    "linkedin.com", "mitre.org", "attack.mitre.org", "cisa.gov", "nist.gov", "wikipedia.org", "medium.com",
    "youtube.com", "malpedia.caad.fkie.fraunhofer.de", "abuse.ch", "threatfox.abuse.ch", "bazaar.abuse.ch",
    "any.run", "hybrid-analysis.com", "joesandbox.com", "tria.ge", "malshare.com", "greynoise.io",
    "cloudflare.com", "akamai.com", "amazonaws.com", "azure.com", "googleapis.com", "gstatic.com",
    "w3.org", "schema.org", "apple.com", "adobe.com", "mozilla.org", "python.org", "pypi.org", "npmjs.com",
}
COMMON_ABUSED_SERVICES = {
    "telegram.org", "api.telegram.org", "t.me", "discord.com", "discordapp.com", "cdn.discordapp.com",
    "slack.com", "hooks.slack.com", "graph.microsoft.com", "drive.google.com", "docs.google.com",
    "sheets.googleapis.com", "dropbox.com", "onedrive.live.com", "pastebin.com", "github.io", "githubusercontent.com",
    "raw.githubusercontent.com", "trello.com", "notion.so", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "workers.dev", "web.app", "firebaseapp.com", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
    "bit.ly", "tinyurl.com", "mega.nz", "transfer.sh", "filebin.net", "gofile.io", "anonfiles.com",
}


def _headings_index(text: str) -> list[tuple[int, str]]:
    idx = []
    for m in patterns.MD_HEADING.finditer(text):
        idx.append((m.start(), m.group(1).strip()))
    return idx


def _heading_for(pos: int, headings: list[tuple[int, str]]) -> str:
    current = ""
    for start, h in headings:
        if start <= pos:
            current = h
        else:
            break
    return current


def _registrable(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _occurrences(text: str, value: str, headings: list[tuple[int, str]], limit: int = 4) -> list[dict[str, Any]]:
    rx = patterns.defang_tolerant_regex(value)
    out = []
    for m in rx.finditer(text):
        start, end = m.start(), m.end()
        raw = m.group(0)
        ctx = text[max(0, start - CONTEXT_CHARS): min(len(text), end + CONTEXT_CHARS)]
        out.append(
            {
                "as_written": raw,
                "defanged": raw.lower() != value.lower(),
                "heading": _heading_for(start, headings),
                "context": re.sub(r"\s+", " ", ctx).strip(),
            }
        )
        if len(out) >= limit:
            break
    return out


def _hints_for(kind: str, value: str, report_url: str, report_source: str) -> list[str]:
    hints: list[str] = []
    host = urlparse(report_url).hostname or ""
    report_domain = _registrable(host) if host else ""
    if kind in {"ip", "ipv6"}:
        h = patterns.ip_hint(value)
        if h:
            hints.append(h)
    if kind == "domain":
        if patterns.looks_like_filename(value):
            hints.append("probably_filename_not_domain")
        reg = _registrable(value)
        if reg in VENDOR_DOMAINS or value in VENDOR_DOMAINS or (report_domain and reg == report_domain):
            hints.append("vendor_or_reference_site")
        if reg in COMMON_ABUSED_SERVICES or value in COMMON_ABUSED_SERVICES:
            hints.append("legitimate_service_possibly_abused_not_attacker_owned")
    if kind == "url":
        hostn = (urlparse(value if "://" in value else "http://" + value).hostname or "").lower()
        reg = _registrable(hostn) if hostn else ""
        if reg in VENDOR_DOMAINS or (report_domain and reg == report_domain):
            hints.append("vendor_or_reference_site")
        if reg in COMMON_ABUSED_SERVICES:
            hints.append("legitimate_service_possibly_abused_not_attacker_owned")
    if kind == "email":
        dom = value.split("@")[-1].lower()
        reg = _registrable(dom)
        if reg in VENDOR_DOMAINS or (report_domain and reg == report_domain):
            hints.append("likely_author_or_vendor_contact")
        if reg in {"gmail.com", "protonmail.com", "proton.me", "outlook.com", "yahoo.com", "mail.ru", "yandex.ru", "tutanota.com"}:
            hints.append("webmail_provider_check_role_in_context")
    if kind == "md5" and len(value) == 32:
        hints.append("md5_or_ja3_check_context")
    return hints


def extract(report_id: str) -> Path:
    config.ensure_dirs()
    with db.session() as s:
        rep = s.get(db.Report, report_id)
        if rep is None:
            raise KeyError(f"no report {report_id}")
    text = registry.report_text(rep)
    if not text:
        raise RuntimeError(f"report {report_id} has no stored text")
    refanged = iocextract.refang_data(text)
    headings = _headings_index(text)

    found: dict[str, set[str]] = defaultdict(set)
    for ip in iocextract.extract_ipv4s(refanged, refang=True):
        found["ip"].add(ip.strip())
    for ip in iocextract.extract_ipv6s(refanged):
        found["ipv6"].add(ip.strip())
    for u in iocextract.extract_urls(refanged, refang=True, strip=True):
        u = u.strip().rstrip(").,;'\"")
        if len(u) > 8:
            found["url"].add(u)
    for h in iocextract.extract_md5_hashes(refanged):
        found["md5"].add(h.lower())
    for h in iocextract.extract_sha1_hashes(refanged):
        found["sha1"].add(h.lower())
    for h in iocextract.extract_sha256_hashes(refanged):
        found["sha256"].add(h.lower())
    try:
        fi = find_iocs(refanged)
        for e in fi.get("email_addresses", []):
            found["email"].add(e.strip().lower())
        for d in fi.get("domains", []):
            d = d.lower().strip(".")
            if "." in d and not d.replace(".", "").isdigit():
                found["domain"].add(d)
        for c in fi.get("cves", []):
            found["cve"].add(c.upper())
        for a in fi.get("asns", []):
            found["asn"].add(a.upper().replace("ASN", "AS"))
        for t in (fi.get("attack_techniques", {}) or {}).get("enterprise", []):
            found["attack_technique"].add(t.upper())
    except Exception:
        pass
    for m in patterns.ATTACK_ID.findall(text):
        found["attack_technique"].add(m.upper())
    for m in patterns.CVE_ID.findall(text):
        found["cve"].add(m.upper())
    for m in patterns.JARM.findall(text):
        found["jarm"].add(m.lower())
    for m in patterns.JA4.findall(text):
        found["ja4"].add(m.lower())
    for m in patterns.JA4S.findall(text):
        found["ja4s"].add(m.lower())
    for m in patterns.JA4X.findall(text):
        found["ja4x"].add(m.lower())

    # domains that are just the host part of a URL we already have stay (they pivot differently)
    # but drop hostnames that are email domains only if they never appear standalone
    email_domains = {e.split("@")[-1] for e in found["email"]}
    standalone_domains = set()
    for d in found["domain"]:
        if d in email_domains:
            rx = patterns.defang_tolerant_regex(d)
            standalone = any(not text[max(0, m.start() - 1)].isalnum() and text[max(0, m.start() - 1)] != "@" for m in rx.finditer(text))
            if not standalone:
                continue
        standalone_domains.add(d)
    found["domain"] = standalone_domains

    actors, families = aliases.detect(text)
    candidates: list[dict[str, Any]] = []
    for kind, values in found.items():
        for v in sorted(values):
            occ = _occurrences(text, v, headings)
            if not occ and kind in {"ip", "domain", "url", "email"}:
                continue
            candidates.append(
                {
                    "type": kind,
                    "value": v,
                    "count": len(occ),
                    "defanged_anywhere": any(o["defanged"] for o in occ),
                    "headings": sorted({o["heading"] for o in occ if o["heading"]}),
                    "hints": _hints_for(kind, v, rep.url, rep.source),
                    "occurrences": occ,
                }
            )
    order = {"ip": 0, "ipv6": 1, "domain": 2, "url": 3, "email": 4, "jarm": 5, "ja4s": 6, "ja4x": 7, "ja4": 8,
             "sha256": 9, "sha1": 10, "md5": 11, "asn": 12, "cve": 13, "attack_technique": 14}
    candidates.sort(key=lambda c: (order.get(c["type"], 99), c["value"]))

    out = {
        "report": {
            "id": rep.id,
            "title": rep.title,
            "source": rep.source,
            "url": rep.url,
            "published": rep.published.isoformat() if rep.published else None,
            "text_path": rep.text_path,
            "detected_actors": actors,
            "detected_families": families,
            "attack_ids": sorted(found["attack_technique"]),
            "cves": sorted(found["cve"]),
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {k: len(v) for k, v in found.items()},
        "hints_legend": {
            "rfc5737_documentation_range": "IP is in an RFC 5737 example range — a placeholder, never real infrastructure.",
            "private_range": "RFC 1918 / private address — internal victim detail, not pivotable.",
            "probably_filename_not_domain": "TLD looks like a file extension; this is a filename, not a domain.",
            "vendor_or_reference_site": "Belongs to a security vendor, the publishing site, or a reference site.",
            "legitimate_service_possibly_abused_not_attacker_owned": "A legitimate service the actor may abuse (dead-drop/C2-over-SaaS). Record as benign_reference unless the specific account/path is attacker-owned.",
            "likely_author_or_vendor_contact": "Email at the publisher's or a vendor's domain — almost always the researcher's contact.",
            "webmail_provider_check_role_in_context": "Webmail address: could be attacker registrant/sender or a researcher; decide from context.",
            "md5_or_ja3_check_context": "32-hex could be an MD5 file hash or a JA3 fingerprint; decide from context.",
        },
        "candidates": candidates,
    }
    path = config.CANDIDATES_DIR / f"{rep.id}.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    with db.session() as s:
        r = s.get(db.Report, report_id)
        if r:
            r.extracted_at = datetime.now(timezone.utc)
            if actors and not r.actors:
                r.actors = actors
            if families and not r.families:
                r.families = families
    return path
