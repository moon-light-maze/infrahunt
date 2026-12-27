"""JA4X — fingerprint of how an X.509 certificate was *generated*, computed locally.

JA4X (FoxIO JA4+ suite) hashes the order of OIDs in the issuer RDNs, subject RDNs and
extensions. Tools that randomise certificate *values* (Sliver, Havoc, scripted openssl
templates) still emit the same OID layout, so this is a passive pivot on any
certificate already obtained from CT logs or scan data — no host contact required.

Format: <issuer_hash12>_<subject_hash12>_<extensions_hash12>, each the first 12 hex of
sha256 over the comma-joined DER-hex OIDs (spec: github.com/FoxIO-LLC/ja4).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID


def oid_to_der_hex(dotted: str) -> str:
    arcs = [int(a) for a in dotted.split(".")]
    if len(arcs) < 2:
        raise ValueError(f"bad OID {dotted}")
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append((arc & 0x7F) | 0x80)
            arc >>= 7
        out.extend(reversed(chunk))
    return out.hex()


def _hash12(oids: list[str]) -> str:
    if not oids:
        return "000000000000"
    joined = ",".join(oid_to_der_hex(o) for o in oids)
    return hashlib.sha256(joined.encode()).hexdigest()[:12]


def _name_oids(name: x509.Name) -> list[str]:
    oids: list[str] = []
    for rdn in name.rdns:
        for attr in rdn:
            oids.append(attr.oid.dotted_string)
    return oids


def ja4x_from_cert(cert: x509.Certificate) -> str:
    issuer = _name_oids(cert.issuer)
    subject = _name_oids(cert.subject)
    try:
        exts = [e.oid.dotted_string for e in cert.extensions]
    except (ValueError, x509.ExtensionNotFound):
        exts = []
    return f"{_hash12(issuer)}_{_hash12(subject)}_{_hash12(exts)}"


def load_cert(data: str | bytes) -> x509.Certificate:
    if isinstance(data, str):
        data = data.encode()
    if b"BEGIN CERTIFICATE" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


@dataclass
class CertSummary:
    sha256: str
    spki_sha256: str
    ja4x: str
    subject: str
    issuer: str
    common_name: str | None
    sans: list[str] = field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    self_signed: bool = False
    serial: str = ""
    validity_days: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256, "spki_sha256": self.spki_sha256, "ja4x": self.ja4x, "subject": self.subject,
            "issuer": self.issuer, "common_name": self.common_name, "sans": self.sans,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "self_signed": self.self_signed, "serial": self.serial, "validity_days": self.validity_days,
        }


def summarize(data: str | bytes) -> CertSummary:
    cert = load_cert(data)
    der = cert.public_bytes(serialization.Encoding.DER)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    cn = None
    try:
        cns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        cn = cns[0].value if cns else None
    except (ValueError, IndexError):
        pass
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
        sans += [str(v) for v in ext.value.get_values_for_type(x509.IPAddress)]
    except (x509.ExtensionNotFound, ValueError):
        pass
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return CertSummary(
        sha256=hashlib.sha256(der).hexdigest(),
        spki_sha256=hashlib.sha256(spki).hexdigest(),
        ja4x=ja4x_from_cert(cert),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        common_name=cn,
        sans=sorted(set(sans)),
        not_before=nb,
        not_after=na,
        self_signed=(cert.issuer == cert.subject),
        serial=format(cert.serial_number, "x"),
        validity_days=(na - nb).days if nb and na else None,
    )
