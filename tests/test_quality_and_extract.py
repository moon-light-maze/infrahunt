"""Quality gate + candidate extraction behaviour on fixture reports."""
from __future__ import annotations

import json

from infrahunt.sources import quality


def test_quality_gate_accepts_technical(technical_text):
    ok, score, reasons = quality.is_technical(technical_text, "New ACME-BEAR campaign", 0.8)
    assert ok, reasons
    assert score >= 40
    assert reasons["ioc_headings"] >= 1
    assert "T1566.002" in reasons["attack_ids"]
    assert reasons["defanged_markers"] >= 2


def test_quality_gate_rejects_marketing(marketing_text):
    ok, score, reasons = quality.is_technical(marketing_text, "Why our platform wins", 0.7)
    assert not ok
    assert reasons["marketing_hits"] >= 3
    assert reasons.get("no_technical_content")


def test_extraction_candidates_and_hints(technical_text, tmp_path):
    from infrahunt import config, db
    from infrahunt.extract import candidates
    from infrahunt.sources import registry

    rep, accepted = registry.store_report(url="https://blog.example/acme", source="test", title="ACME-BEAR campaign",
                                          text=technical_text, published=None, source_weight=0.8)
    assert accepted
    path = candidates.extract(rep.id)
    data = json.loads(path.read_text())
    by_val = {(c["type"], c["value"]): c for c in data["candidates"]}

    # refanged C2 domain and IP present
    assert ("domain", "update-cdn-sync.example.com") in by_val
    assert ("ip", "198.51.100.23") in by_val
    # RFC 5737 doc-range IP flagged
    doc_ip = by_val[("ip", "192.0.2.55")]
    assert "rfc5737_documentation_range" in doc_ip["hints"]
    # sha256 captured
    assert any(t == "sha256" for t, _ in by_val)
    # attacker registrant email captured
    assert ("email", "attacker-email@example.net") in by_val
    # webmail hint keys off the provider domain (no mailbox name, so no real address is implied)
    assert "webmail_provider_check_role_in_context" in candidates._hints_for("email", "@protonmail.com", rep.url, rep.source)
    # ATT&CK + CVE end up as context candidates
    assert ("attack_technique", "T1566.002") in by_val
    assert ("cve", "CVE-2024-99999") in by_val
    # occurrences carry context + defang flag
    dom = by_val[("domain", "update-cdn-sync.example.com")]
    assert dom["defanged_anywhere"]
    assert any("C2" in o["context"] or "beacons" in o["context"] for o in dom["occurrences"])
