"""Ownership tagging from graph shape.

  attacker_controlled     hosts/domains the operator owns (blockable)
  compromised_third_party a victim device relaying (a router, an IoT box) — never block, notify
  operator_artifact       fingerprints, certs, registrant accounts, actor/report nodes
  benign                  reference/vendor/shared infrastructure
  ambiguous               unclassified — UNPUBLISHABLE by default

Shape heuristic for the victim/relay tier: a routable host in a residential/ISP ASN with
many inbound resolution/relay edges and little else looks like a compromised relay, not a
controller; a host many residential devices converge on is a controller. Anything left
ambiguous stays out of exports.
"""
from __future__ import annotations

from typing import Any

import networkx as nx
from sqlalchemy import select

from .. import db
from ..filter import benign as benignmod
from .store import load_graph

ARTIFACT_NODE_TYPES = {"certificate", "ja4x", "jarm", "ja4s", "spki", "favicon_hash", "body_hash", "title",
                       "asn", "netblock", "registrar", "nameserver", "port_profile", "actor", "report",
                       "malware_family", "pulse", "orkl_report"}


def _asn_of(g: nx.MultiDiGraph, nid: str) -> tuple[str | None, str | None]:
    asn = g.nodes[nid].get("attrs", {}).get("asn")
    as_name = g.nodes[nid].get("attrs", {}).get("as_name")
    if not asn:
        for _, dst, ed in g.out_edges(nid, data=True):
            if ed.get("relation") in {"hosted_in", "shares_asn"} and g.nodes[dst].get("type") == "asn":
                asn = g.nodes[dst].get("value")
                as_name = g.nodes[dst].get("attrs", {}).get("as_name")
                break
    return asn, as_name


def classify(g: nx.MultiDiGraph | None = None) -> dict[str, dict[str, Any]]:
    g = g or load_graph()
    result: dict[str, dict[str, Any]] = {}
    for nid, data in g.nodes(data=True):
        ntype = data.get("type")
        if ntype in ARTIFACT_NODE_TYPES:
            result[nid] = {"ownership": "operator_artifact", "reason": f"{ntype} is an operator-level artifact"}
            continue
        if data.get("status") == "benign":
            result[nid] = {"ownership": "benign", "reason": data.get("attrs", {}).get("benign_reason", "benign")}
            continue
        role = data.get("attrs", {}).get("role")
        if role in {"c2", "payload_host", "redirector", "exfil", "staging", "phishing_domain", "phishing_sender"}:
            result[nid] = {"ownership": "attacker_controlled", "reason": f"analyst-assigned role {role}"}
            continue
        if ntype in {"ip", "ipv6"}:
            asn, as_name = _asn_of(g, nid)
            kind = benignmod.asn_kind(as_name)
            indeg = sum(1 for _, _, ed in g.in_edges(nid, data=True) if ed.get("relation") in {"resolves_to", "relay_for", "resolved_from"})
            residential_sources = 0
            for src, _, ed in g.in_edges(nid, data=True):
                s_asn, s_name = _asn_of(g, src)
                if benignmod.asn_kind(s_name) == "residential":
                    residential_sources += 1
            if kind == "residential" and indeg <= 2 and g.out_degree(nid) <= 1:
                result[nid] = {"ownership": "compromised_third_party", "reason": f"residential/ISP ASN ({as_name}) with sparse edges — likely a relay/victim, not a controller"}
                continue
            if residential_sources >= 5:
                result[nid] = {"ownership": "attacker_controlled", "reason": f"{residential_sources} residential devices converge here — controller shape"}
                continue
        # domains/urls/emails default to attacker_controlled only if reached via strong signal, else ambiguous
        strong = any(ed.get("signal_class") in {"cert", "tls_fp", "http", "report"} for _, _, ed in list(g.in_edges(nid, data=True)) + list(g.out_edges(nid, data=True)))
        if data.get("status") in {"seed", "confirmed"}:
            result[nid] = {"ownership": "attacker_controlled", "reason": "from a triaged report seed"}
        elif strong:
            result[nid] = {"ownership": "attacker_controlled", "reason": "corroborated by a certificate/fingerprint/HTTP or report signal"}
        else:
            result[nid] = {"ownership": "ambiguous", "reason": "only weak (hosting/dns) signals — not publishable"}
    return result


def apply(g: nx.MultiDiGraph | None = None) -> dict[str, int]:
    g = g or load_graph()
    tags = classify(g)
    counts: dict[str, int] = {}
    with db.session() as s:
        for nid, info in tags.items():
            node = s.get(db.Node, nid)
            if node is None:
                continue
            # never downgrade an explicit attacker/compromised label to ambiguous once set from a seed
            if node.ownership in {"attacker_controlled", "compromised_third_party"} and info["ownership"] == "ambiguous":
                pass
            else:
                node.ownership = info["ownership"]
            node.attrs = {**(node.attrs or {}), "ownership_reason": info["reason"]}
            counts[node.ownership] = counts.get(node.ownership, 0) + 1
    return counts


def publishable(node: db.Node) -> bool:
    return node.ownership in {"attacker_controlled", "operator_artifact"} and node.status != "benign"
