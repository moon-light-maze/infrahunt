"""Exports of publishable findings: CSV, JSON, and a STIX 2.1 bundle.

Only attacker_controlled / operator_artifact nodes above the confidence floor are exported;
ambiguous and compromised_third_party nodes never leave the dashboard.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from . import queries


def _stix(findings: list[dict], out: Path) -> Path:
    import stix2

    objects = []
    actor_objs: dict[str, stix2.IntrusionSet] = {}
    report_refs: dict[str, list] = {}
    for f in findings:
        val, typ = f["value"], f["type"]
        if typ in {"ip", "ipv6"}:
            pattern = f"[ipv4-addr:value = '{val}']" if typ == "ip" else f"[ipv6-addr:value = '{val}']"
        elif typ == "domain":
            pattern = f"[domain-name:value = '{val}']"
        elif typ == "url":
            pattern = f"[url:value = '{val}']"
        elif typ == "email":
            pattern = f"[email-addr:value = '{val}']"
        else:
            continue
        desc = "; ".join(e["summary"] for e in f.get("evidence", [])[:4])
        ind = stix2.Indicator(
            name=f"{typ}:{val}",
            pattern=pattern,
            pattern_type="stix",
            confidence=int(f["confidence"] * 100),
            description=f"Discovered via {', '.join(f.get('methods', []))}. Signals: {', '.join(f.get('signals', []))}. {desc}"[:1000],
            labels=["malicious-activity"],
        )
        objects.append(ind)
        for a in f.get("actors", []):
            if a not in actor_objs:
                actor_objs[a] = stix2.IntrusionSet(name=a)
                objects.append(actor_objs[a])
            objects.append(stix2.Relationship(ind, "indicates", actor_objs[a]))
        for rid in f.get("reports", []):
            report_refs.setdefault(rid, []).append(ind)
    for rid, inds in report_refs.items():
        objects.append(stix2.Report(name=f"infrahunt findings for report {rid}", published=inds[0].created,
                                    object_refs=[i.id for i in inds], report_types=["threat-report"]))
    bundle = stix2.Bundle(objects=objects, allow_custom=True)
    path = out.with_suffix(".stix.json")
    path.write_text(bundle.serialize(pretty=True), encoding="utf-8")
    return path


def export(fmt: str, out: Path, actor: str | None = None) -> Path:
    findings = queries.findings(actor=actor)
    out.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "stix":
        return _stix(findings, out)
    if fmt == "csv":
        path = out.with_suffix(".csv")
        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["type", "value", "confidence", "ownership", "status", "actors", "reports", "signals", "methods", "first_seen", "last_seen"])
            for f in findings:
                w.writerow([f["type"], f["value"], f["confidence"], f["ownership"], f["status"],
                            "|".join(f.get("actors", [])), "|".join(f.get("reports", [])),
                            "|".join(f.get("signals", [])), "|".join(f.get("methods", [])), f["first_seen"], f["last_seen"]])
        return path
    if fmt == "json":
        path = out.with_suffix(".json")
        path.write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")
        return path
    raise ValueError(f"unknown format {fmt!r} (stix|csv|json)")
