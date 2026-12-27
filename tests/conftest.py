"""Test fixtures: isolated data dir + DB per test session, no network."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch):
    """Point INFRAHUNT_DATA at a temp dir and reset module singletons so each test
    gets a fresh SQLite database."""
    monkeypatch.setenv("INFRAHUNT_DATA", str(tmp_path / "data"))
    # drop cached modules state
    for mod in ("infrahunt.config", "infrahunt.db"):
        if mod in sys.modules:
            sys.modules[mod].__dict__.pop("_engine", None)
    import infrahunt.config as config
    import infrahunt.db as db

    config.DATA_DIR = tmp_path / "data"
    config.CANDIDATES_DIR = config.DATA_DIR / "candidates"
    config.SEEDS_DIR = config.DATA_DIR / "seeds"
    config.REPORTS_DIR = config.DATA_DIR / "reports"
    config.ALIASES_DIR = config.DATA_DIR / "aliases"
    config.DB_PATH = config.DATA_DIR / "infrahunt.sqlite"
    config.settings.cache_clear()
    config.providers_config.cache_clear()
    db._engine = None
    db._SessionLocal = None
    yield
    db._engine = None
    db._SessionLocal = None


TECHNICAL_REPORT = """# New ACME-BEAR campaign targets telecoms

## Summary
ACME-BEAR (also tracked as Storm-9999) delivered a new implant via spearphishing (T1566.002),
with command and control over HTTPS (T1071.001) using CVE-2024-99999.

## Infrastructure analysis
The second-stage implant beacons to update-cdn-sync.example[.]com resolving to 198.51.100.23.
A staging server was observed at hxxps://files.update-cdn-sync.example[.]com/loader.bin.
The team server presented a self-signed certificate. Contact our research team at
research@example.org with questions.

## Indicators of Compromise
- update-cdn-sync.example[.]com — C2 domain
- 198.51.100.23 — C2 server
- 192.0.2.55 — example IP used in the packet capture illustration
- 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 — loader SHA256
- attacker-email@example.net — registrant email for the C2 domain
"""

MARKETING_POST = """# Why our platform wins

Join our webinar to learn more about our solution. Request a demo today! Our platform
delivers unmatched visibility. Contact sales for pricing and a free trial. Award-winning
partnership announcement inside.
"""


@pytest.fixture
def technical_text() -> str:
    return TECHNICAL_REPORT


@pytest.fixture
def marketing_text() -> str:
    return MARKETING_POST
