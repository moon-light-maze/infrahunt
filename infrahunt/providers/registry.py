"""Provider factory."""
from __future__ import annotations

from .base import Provider
from .censys import Censys
from .crtsh import CrtSh
from .cymru import Cymru
from .greynoise import GreyNoise
from .internetdb import InternetDB
from .mnemonic import MnemonicPDNS
from .netlas import Netlas
from .orkl import ORKL
from .otx import OTX
from .rdap import RDAP
from .ripestat import RIPEstat
from .securitytrails import SecurityTrails
from .threatfox import ThreatFox
from .urlscan import URLScan
from .validin import Validin
from .virustotal import VirusTotal
from .wayback import Wayback

PROVIDERS: dict[str, type[Provider]] = {
    p.name: p
    for p in (CrtSh, InternetDB, MnemonicPDNS, RDAP, Cymru, RIPEstat, Wayback, ORKL, ThreatFox,
              VirusTotal, OTX, Censys, Netlas, URLScan, Validin, SecurityTrails, GreyNoise)
}


def make(name: str) -> Provider | None:
    cls = PROVIDERS.get(name)
    return cls() if cls else None


def all_status() -> list[dict]:
    out = []
    for name, cls in PROVIDERS.items():
        inst = cls()
        ok, why = inst.available()
        out.append({"name": name, "available": ok, "reason": why, "requires_key": inst.requires_key, "notes": inst.cfg.get("notes", "")})
    return out
