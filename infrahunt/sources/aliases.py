"""Threat-actor and malware-family alias matching.

Aliases come from the public MISP Galaxy clusters (threat-actor.json, malpedia.json).
`infrahunt sources sync-aliases` downloads them into data/aliases/. Without them a
small built-in list keeps the quality gate and candidate metadata functional.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

import httpx

from .. import config

MISP_ACTORS_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
MISP_MALPEDIA_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/malpedia.json"

BUILTIN_ACTORS = {
    "APT28": ["Fancy Bear", "Sofacy", "Forest Blizzard", "Pawn Storm"],
    "APT29": ["Cozy Bear", "Midnight Blizzard", "Nobelium", "The Dukes"],
    "Volt Typhoon": ["Bronze Silhouette", "Vanguard Panda", "Voltzite"],
    "Flax Typhoon": ["Ethereal Panda", "RedJuliett"],
    "Salt Typhoon": ["GhostEmperor", "FamousSparrow", "Earth Estries"],
    "Lazarus Group": ["Hidden Cobra", "Diamond Sleet", "Labyrinth Chollima"],
    "Kimsuky": ["Emerald Sleet", "Velvet Chollima", "APT43"],
    "Sandworm": ["Seashell Blizzard", "Voodoo Bear", "APT44"],
    "Turla": ["Secret Blizzard", "Venomous Bear", "Snake"],
    "MuddyWater": ["Mango Sandstorm", "Static Kitten", "Seedworm"],
    "Charming Kitten": ["Mint Sandstorm", "APT35", "Phosphorus"],
    "Scattered Spider": ["Octo Tempest", "UNC3944", "0ktapus"],
    "FIN7": ["Carbanak", "Sangria Tempest", "Carbon Spider"],
    "TA505": ["Evil Corp", "Graceful Spider"],
    "Mustang Panda": ["Twill Typhoon", "Stately Taurus", "Bronze President"],
    "APT41": ["Brass Typhoon", "Wicked Panda", "Double Dragon"],
    "UNC5221": [],
    "Gamaredon": ["Aqua Blizzard", "Primitive Bear", "Shuckworm"],
}
BUILTIN_FAMILIES = [
    "Cobalt Strike", "Sliver", "Havoc", "Mythic", "Brute Ratel", "Metasploit", "Meterpreter", "AsyncRAT",
    "QuasarRAT", "Remcos", "NanoCore", "njRAT", "DarkGate", "IcedID", "QakBot", "Qbot", "Emotet",
    "TrickBot", "BumbleBee", "Pikabot", "Latrodectus", "Lumma", "LummaC2", "RedLine", "Vidar", "Raccoon",
    "StealC", "Rhadamanthys", "Amadey", "SystemBC", "PlugX", "ShadowPad", "Winnti", "Gh0st RAT", "KV-botnet",
    "Mirai", "Mozi", "Raptor Train", "Cuttlefish", "HiatusRAT", "ZuoRAT", "Badbox", "Vo1d", "Kimwolf",
    "LockBit", "BlackCat", "ALPHV", "Akira", "Play", "Black Basta", "Cl0p", "RansomHub", "Medusa",
    "Qilin", "BianLian", "Royal", "Hive", "Conti", "Ryuk", "Dridex", "Ursnif", "Gozi", "Zloader", "Snake Keylogger",
    "Agent Tesla", "FormBook", "XLoader", "GuLoader", "SocGholish", "FakeUpdates", "ClearFake", "Parrot TDS",
    "Ngioweb", "Popa", "IPIDEA", "NetNut", "Grass", "Xmrig", "Supershell", "Viper", "Empire", "Covenant",
    "PoshC2", "Merlin", "Godzilla", "China Chopper", "Behinder", "AntSword", "Neo-reGeorg",
]
GENERIC_ALIASES = {"snake", "play", "hive", "royal", "medusa", "grass", "viper", "empire", "storm", "panda",
                   "bear", "kitten", "spider", "tempest", "blizzard", "typhoon", "sleet", "sandstorm", "dust",
                   "flood", "tsunami", "rain", "hail", "cloud", "lynx", "wolf", "eagle", "unknown", "anonymous",
                   "team", "group", "operation", "project", "cobalt", "silver", "gold", "bronze", "shadow"}


def sync() -> dict[str, int]:
    config.ensure_dirs()
    counts = {}
    with httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": config.settings()["user_agent"]}) as c:
        for name, url in (("threat-actor.json", MISP_ACTORS_URL), ("malpedia.json", MISP_MALPEDIA_URL)):
            r = c.get(url)
            r.raise_for_status()
            (config.ALIASES_DIR / name).write_text(r.text, encoding="utf-8")
            counts[name] = len(r.json().get("values", []))
    load_tables.cache_clear()
    return counts


@lru_cache(maxsize=1)
def load_tables() -> tuple[dict[str, str], dict[str, str]]:
    """Return (actor_alias->canonical, family_alias->canonical), lowercase keys."""
    actors: dict[str, str] = {}
    families: dict[str, str] = {}

    def add(table: dict[str, str], alias: str, canonical: str) -> None:
        a = alias.strip()
        if len(a) < 4 or a.lower() in GENERIC_ALIASES or not re.search(r"[a-z]", a, re.I):
            return
        table.setdefault(a.lower(), canonical)

    p = config.ALIASES_DIR / "threat-actor.json"
    if p.exists():
        try:
            for v in json.loads(p.read_text(encoding="utf-8")).get("values", []):
                canon = v.get("value", "")
                add(actors, canon, canon)
                for syn in (v.get("meta", {}) or {}).get("synonyms", []) or []:
                    add(actors, syn, canon)
        except (json.JSONDecodeError, AttributeError):
            pass
    for canon, syns in BUILTIN_ACTORS.items():
        add(actors, canon, canon)
        for s in syns:
            add(actors, s, canon)

    p = config.ALIASES_DIR / "malpedia.json"
    if p.exists():
        try:
            for v in json.loads(p.read_text(encoding="utf-8")).get("values", []):
                canon = v.get("value", "")
                add(families, canon, canon)
                for syn in (v.get("meta", {}) or {}).get("synonyms", []) or []:
                    add(families, syn, canon)
        except (json.JSONDecodeError, AttributeError):
            pass
    for f in BUILTIN_FAMILIES:
        add(families, f, f)
    return actors, families


def _compile(table: dict[str, str]) -> re.Pattern:
    names = sorted(table.keys(), key=len, reverse=True)
    return re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in names) + r")(?![\w-])", re.I)


@lru_cache(maxsize=1)
def _regexes() -> tuple[re.Pattern, re.Pattern]:
    actors, families = load_tables()
    return _compile(actors), _compile(families)


def detect(text: str, max_each: int = 12) -> tuple[list[str], list[str]]:
    actors, families = load_tables()
    ra, rf = _regexes()
    found_a: dict[str, int] = {}
    for m in ra.finditer(text):
        canon = actors[m.group(1).lower()]
        found_a[canon] = found_a.get(canon, 0) + 1
    found_f: dict[str, int] = {}
    for m in rf.finditer(text):
        canon = families[m.group(1).lower()]
        found_f[canon] = found_f.get(canon, 0) + 1
    top_a = [k for k, _ in sorted(found_a.items(), key=lambda kv: -kv[1])[:max_each]]
    top_f = [k for k, _ in sorted(found_f.items(), key=lambda kv: -kv[1])[:max_each]]
    return top_a, top_f
