"""Quality gate: keep technical reports (TTPs, campaign analysis, IOCs); discard the rest.

Scores 0-100 with a reasons dict so rejected items can be audited and the
threshold tuned. Deliberately conservative: it is cheaper to discard a thin
post than to triage its non-indicators.
"""
from __future__ import annotations

import re
from typing import Any

import iocextract
from ioc_finder import find_iocs

from ..extract import patterns
from . import aliases


def _indicator_counts(text: str) -> dict[str, int]:
    refanged = iocextract.refang_data(text)
    counts = {
        "ips": len(set(iocextract.extract_ipv4s(refanged, refang=True))),
        "urls": len(set(iocextract.extract_urls(refanged, refang=True))),
        "hashes": len(set(iocextract.extract_hashes(refanged))),
        "emails": len(set(iocextract.extract_emails(refanged, refang=True))),
    }
    try:
        found = find_iocs(refanged)
        counts["domains"] = len(set(d for d in found.get("domains", []) if not patterns.looks_like_filename(d)))
    except Exception:  # ioc_finder is best-effort
        counts["domains"] = 0
    return counts


def score(text: str, title: str = "", source_weight: float = 0.7) -> tuple[int, dict[str, Any]]:
    reasons: dict[str, Any] = {}
    total = 0.0

    counts = _indicator_counts(text)
    n_ind = counts["ips"] + counts["domains"] + counts["urls"] + counts["hashes"]
    reasons["indicators"] = counts
    total += min(35, 5 * n_ind)

    defanged = len(patterns.DEFANG_MARKERS.findall(text))
    reasons["defanged_markers"] = defanged
    total += min(15, 3 * defanged)

    headings = patterns.IOC_HEADING.findall(text)
    reasons["ioc_headings"] = len(headings)
    if headings:
        total += 15

    attack_ids = sorted(set(patterns.ATTACK_ID.findall(text)))
    reasons["attack_ids"] = attack_ids[:20]
    total += min(10, 3 * len(attack_ids))

    cves = sorted(set(m.upper() for m in patterns.CVE_ID.findall(text)))
    reasons["cves"] = cves[:20]
    total += min(5, 2 * len(cves))

    actors, families = aliases.detect(f"{title}\n{text}")
    reasons["actors"], reasons["families"] = actors, families
    if actors or families:
        total += 10

    length = len(text)
    reasons["length"] = length
    if length > 2500:
        total += 10
    elif length < 800:
        total -= 15

    marketing = len(patterns.MARKETING.findall(text))
    reasons["marketing_hits"] = marketing
    total -= min(20, 5 * marketing)
    if n_ind == 0 and not attack_ids:
        total -= 20
        reasons["no_technical_content"] = True

    total += 10 * float(source_weight)
    reasons["source_weight"] = source_weight

    s = int(max(0, min(100, round(total))))
    reasons["score"] = s
    return s, reasons


def is_technical(text: str, title: str = "", source_weight: float = 0.7, threshold: int = 40) -> tuple[bool, int, dict[str, Any]]:
    s, reasons = score(text, title, source_weight)
    return s >= threshold, s, reasons
