"""Seed schema validation, loading, confidence decay, ownership, and corroboration."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from infrahunt import config, db
from infrahunt.seeds.schema import SeedFile, SeedItem


def _mk_report(text="x " * 500, rid_url="https://x.test/r1"):
    from infrahunt.sources import registry

    rep, _ = registry.store_report(url=rid_url, source="test", title="t", text=text, published=None,
                                   source_weight=0.8, force_accept=True)
    return rep


def test_seed_schema_rejects_keep_with_fp_role():
    with pytest.raises(Exception):
        SeedItem(type="email", value="author@example.org", decision="keep", role="researcher_contact",
                 confidence=0.2, rationale="author contact from the byline")


def test_seed_schema_rejects_kept_cve():
    with pytest.raises(Exception):
        SeedItem(type="cve", value="CVE-2024-1", decision="keep", role="c2", confidence=0.5,
                 rationale="this should not be allowed at all")


def test_seed_load_roundtrip(technical_text):
    rep = _mk_report(technical_text)
    sf = SeedFile(
        report_id=rep.id, actors=["ACME-BEAR"], campaign=None,
        summary="ACME-BEAR spearphishing campaign against telecoms with HTTPS C2 per the report.",
        ttps=["T1566.002", "T1071.001"],
        items=[
            SeedItem(type="domain", value="update-cdn-sync.example.com", decision="keep", role="c2", actor="ACME-BEAR",
                     confidence=0.9, rationale="listed under IOCs as the C2 domain"),
            SeedItem(type="ip", value="198.51.100.23", decision="keep", role="c2", actor="ACME-BEAR",
                     confidence=0.9, rationale="listed under IOCs as the C2 server"),
            SeedItem(type="ip", value="192.0.2.55", decision="drop", role="example_placeholder",
                     confidence=0.0, rationale="RFC 5737 documentation range used in an illustration"),
            SeedItem(type="email", value="research@example.org", decision="drop", role="researcher_contact",
                     confidence=0.0, rationale="vendor research contact from the report footer"),
            SeedItem(type="email", value="attacker-email@example.net", decision="keep", role="operator_registrant",
                     actor="ACME-BEAR", confidence=0.7, rationale="registrant email for the C2 domain per the report"),
        ],
    )
    path = config.SEEDS_DIR / f"{rep.id}.json"
    config.ensure_dirs()
    path.write_text(sf.model_dump_json(indent=2))
    from infrahunt.seeds import load as seedload

    res = seedload.load(rep.id)
    assert res["ok"], res
    assert res["kept_infra"] == 3
    assert res["dropped"] == 2
    with db.session() as s:
        dom = s.get(db.Node, "domain:update-cdn-sync.example.com")
        assert dom is not None and dom.status == "seed" and dom.ownership == "attacker_controlled"
        actor = s.get(db.Node, "actor:ACME-BEAR")
        assert actor is not None


def test_seed_load_reports_validation_errors(technical_text):
    rep = _mk_report(technical_text, "https://x.test/r2")
    config.ensure_dirs()
    bad = {"report_id": rep.id, "summary": "too short", "items": []}
    (config.SEEDS_DIR / f"{rep.id}.json").write_text(json.dumps(bad))
    from infrahunt.seeds import load as seedload

    res = seedload.load(rep.id)
    assert not res["ok"]
    assert any("summary" in e for e in res["errors"])


def test_confidence_decay_half_life():
    from infrahunt.graph import confidence

    now = datetime.now(timezone.utc)
    fresh = confidence.edge_confidence(sensor="scan", relation="resolves_to", last_seen=now, corroborating=["dns"], now=now)
    hl = confidence.half_life_days("resolves_to")
    aged = confidence.edge_confidence(sensor="scan", relation="resolves_to",
                                      last_seen=now - timedelta(days=hl), corroborating=["dns"], now=now)
    assert aged == pytest.approx(fresh / 2, rel=0.01)
    # relay claims decay much faster than cert-structure claims
    assert confidence.half_life_days("relay_for") < confidence.half_life_days("shares_ja4x")


def test_two_signal_matrix():
    from infrahunt.filter.corroborate import _independent

    assert _independent({"dns"}) == 1
    assert _independent({"dns", "tls_fp"}) == 2
    # equivalent pair collapses to one
    assert _independent({"cert", "tls_fp"}) == 1
    assert _independent({"cert", "tls_fp", "dns"}) == 2


def test_corroborate_holds_single_signal_then_promotes(technical_text, monkeypatch):
    from infrahunt.filter import benign, corroborate
    from infrahunt.workers.base import Candidate, RunContext

    # documentation-range IPs are normally excluded as non-routable; treat this one as routable
    # so the test exercises corroboration without naming a real host
    monkeypatch.setattr(benign, "classify_ip", lambda ip, ctx=None, asn=None: ("unknown", ""))

    ctx = RunContext(run_id=None, allowed_providers=set())  # no live providers
    via = "domain:update-cdn-sync.example.com"
    c1 = Candidate(node_type="ip", value="203.0.113.7", relation="resolves_to", signal_class="dns",
                   provider="test", worker="passive_dns", summary="resolved", via_node=via)
    out1 = corroborate.process([c1], ctx)
    assert out1.leads_new == 1 and not out1.written_nodes
    # second, independent signal arrives on a later run -> promoted
    c2 = Candidate(node_type="ip", value="203.0.113.7", relation="shares_jarm", signal_class="tls_fp",
                   provider="test", worker="tls_fp", summary="same jarm", via_node="jarm:aaaa")
    out2 = corroborate.process([c2], ctx)
    assert "ip:203.0.113.7" in out2.written_nodes
    assert out2.promoted_leads >= 1
    with db.session() as s:
        n = s.get(db.Node, "ip:203.0.113.7")
        assert n is not None and n.status == "probable"


def test_benign_classification_excludes_with_reason():
    from infrahunt.filter import corroborate
    from infrahunt.workers.base import Candidate, RunContext

    ctx = RunContext(run_id=None, allowed_providers=set())
    c = Candidate(node_type="domain", value="github.com", relation="resolved_from", signal_class="dns",
                  provider="test", worker="passive_dns", summary="x", via_node="ip:192.0.2.1")
    out = corroborate.process([c], ctx)
    assert out.benign and out.benign[0][0] == "domain:github.com"
    with db.session() as s:
        n = s.get(db.Node, "domain:github.com")
        assert n.status == "benign" and (n.attrs or {}).get("benign_reason")


def test_quota_ledger_refuses_over_limit(monkeypatch):
    from infrahunt import config as cfg
    from infrahunt.budget import ledger

    monkeypatch.setattr(cfg, "providers_config", lambda: {"testprov": {"limits": [{"window": "day", "calls": 2}]}})
    ledger.record("testprov", "e1")
    ledger.record("testprov", "e2")
    with pytest.raises(ledger.QuotaExceeded):
        ledger.check("testprov")
    # cached + skipped calls don't count against the window
    ledger.record("testprov", "e3", cached=True)
    ledger.record("testprov", "e4", skipped=True, reason="quota")
    assert ledger.calls_in_window("testprov", "day") == 2


def test_ownership_ambiguous_unpublishable():
    from infrahunt.graph import ownership, store

    with db.session() as s:
        store.upsert_node(s, "ip", "198.18.0.9")  # no strong edges
    ownership.apply()
    with db.session() as s:
        n = s.get(db.Node, "ip:198.18.0.9")
        assert n.ownership == "ambiguous"
        assert not ownership.publishable(n)


def test_ja4x_stable_across_value_randomization():
    """Two certs with different subjects/serials but the same generation template share JA4X."""
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from infrahunt.fingerprints import ja4x

    def make(cn: str):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, cn + " org"),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        return (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2026, 1, 1) + timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn + ".test")]), critical=False)
                .sign(key, hashes.SHA256()))

    a, b = make("alpha-random-1"), make("beta-random-2")
    assert ja4x.ja4x_from_cert(a) == ja4x.ja4x_from_cert(b)
    sa, sb = ja4x.summarize(a.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM)), None
    assert sa.self_signed and sa.ja4x
