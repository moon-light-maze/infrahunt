"""Certificate Transparency: enumerate certs for seed domains, pivot on shared cert fields,
compute JA4X locally from every cert obtained, and derive naming-convention watches.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ..fingerprints import ja4x as ja4xmod
from .base import Candidate, NodeRef, Worker


def registrable(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


class CTWorker(Worker):
    name = "ct_watch"
    signal_class = "cert"
    applies_to = {"domain", "certificate"}
    technique = "Certificate Transparency monitoring"
    description = "CT logs record every publicly-trusted cert at issuance; pivot on SANs, issuer, org, SPKI reuse, and locally-computed JA4X."

    def expand(self, node: NodeRef) -> list[Candidate]:
        if node.type == "domain":
            return self._from_domain(node)
        if node.type == "certificate":
            return self._from_cert(node)
        return []

    def _from_domain(self, node: NodeRef) -> list[Candidate]:
        crt = self.ctx.provider("crtsh")
        if crt is None:
            return []
        rows = self.ctx.call("crtsh", crt.search_domain, node.value) or []
        out: list[Candidate] = []
        sib_domains: set[str] = set()
        reg = registrable(node.value)
        naming_tokens: dict[str, int] = {}
        for row in rows[:150]:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if not name or name == node.value:
                    continue
                if registrable(name) == reg:
                    sib_domains.add(name)
                else:
                    # cross-registrable SAN sibling: a strong link (same cert covers unrelated domains)
                    sib_domains.add(name)
                label = name.split(".")[0]
                for tok in re.findall(r"[a-z]{4,}", label):
                    naming_tokens[tok] = naming_tokens.get(tok, 0) + 1
        for d in sorted(sib_domains)[:60]:
            same_reg = registrable(d) == reg
            out.append(self.cand(node, "domain", d, "san_sibling" if not same_reg else "subdomain_of",
                                 provider="crtsh", sensor="ct", signal_class="cert",
                                 summary=f"{d} shares a CT certificate lineage with {node.value}", raw={}, reverse=True))
        # emit a naming-convention watch suggestion as an artifact node
        common = sorted(((t, c) for t, c in naming_tokens.items() if c >= 3), key=lambda x: -x[1])[:5]
        if common:
            pattern = "|".join(t for t, _ in common)
            out.append(self.cand(node, "title", f"ct-naming:{pattern}", "suggests_watch", provider="crtsh", sensor="computed",
                                 signal_class="cert", artifact=True, summary=f"Recurring cert-name tokens for {reg}: {pattern}",
                                 raw={"tokens": dict(common)}))
        return out

    def _from_cert(self, node: NodeRef) -> list[Candidate]:
        # node.value is a cert sha256; attrs may carry spki_sha256 + ja4x for pivoting
        out: list[Candidate] = []
        crt = self.ctx.provider("crtsh")
        spki = node.attrs.get("spki_sha256")
        if crt is not None and spki:
            rows = self.ctx.call("crtsh", crt.search_spki, spki) or []
            names: set[str] = set()
            for row in rows[:100]:
                for name in str(row.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name and "." in name:
                        names.add(name)
            for d in sorted(names)[:40]:
                out.append(self.cand(node, "domain", d, "shares_spki", provider="crtsh", sensor="ct", signal_class="cert",
                                     summary=f"{d} reuses the same public key (SPKI {spki[:12]}…)", raw={}))
        return out
