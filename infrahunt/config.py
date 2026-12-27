"""Paths, environment, and YAML configuration for infrahunt.

The project root is discovered from the INFRAHUNT_HOME environment variable or,
failing that, the directory containing pyproject.toml above this package.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv


def project_root() -> Path:
    env = os.environ.get("INFRAHUNT_HOME")
    if env:
        return Path(env).expanduser().resolve()
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").exists():
            return parent
    return Path.cwd()


ROOT = project_root()
CONFIG_DIR = ROOT / "config"
DATA_DIR = Path(os.environ.get("INFRAHUNT_DATA", ROOT / "data"))
CANDIDATES_DIR = DATA_DIR / "candidates"
SEEDS_DIR = DATA_DIR / "seeds"
REPORTS_DIR = DATA_DIR / "reports"
ALIASES_DIR = DATA_DIR / "aliases"
HYPOTHESES_DIR = ROOT / "hypotheses"
DB_PATH = DATA_DIR / "infrahunt.sqlite"

load_dotenv(ROOT / ".env")


def ensure_dirs() -> None:
    for d in (DATA_DIR, CANDIDATES_DIR, SEEDS_DIR, REPORTS_DIR, ALIASES_DIR, HYPOTHESES_DIR):
        d.mkdir(parents=True, exist_ok=True)


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@lru_cache(maxsize=None)
def providers_config() -> dict[str, Any]:
    return _load_yaml(CONFIG_DIR / "providers.yaml").get("providers", {})


@lru_cache(maxsize=None)
def feeds_config() -> list[dict[str, Any]]:
    return _load_yaml(CONFIG_DIR / "feeds.yaml").get("feeds", [])


@lru_cache(maxsize=None)
def settings() -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "quality_threshold": 40,
        "max_hops": 3,
        "max_frontier_per_hop": 40,
        "confidence_floor": 0.15,
        "retire_below": 0.05,
        "user_agent": "infrahunt/0.1 (defensive threat-intel research; +https://localhost)",
        "half_lives_days": {
            "resolves_to": 45,
            "resolved_from": 45,
            "shares_ja4x": 180,
            "shares_jarm": 120,
            "shares_cert": 120,
            "shares_spki": 180,
            "cert_for": 120,
            "san_sibling": 90,
            "hosted_in": 60,
            "shares_asn": 60,
            "shares_port_profile": 30,
            "shares_favicon": 60,
            "shares_body_hash": 45,
            "shares_title": 30,
            "framework_default": 180,
            "registered_via": 365,
            "uses_nameserver": 180,
            "relay_for": 7,
            "mentioned_in": 3650,
            "attributed_to": 3650,
            "default": 60,
        },
        "sensor_weights": {
            "local_active": 1.0,
            "scan": 0.85,
            "ct": 0.8,
            "passive_dns": 0.7,
            "report": 0.95,
            "computed": 0.75,
            "registration": 0.6,
            "aggregator": 0.65,
        },
    }
    user = _load_yaml(CONFIG_DIR / "settings.yaml")
    for k, v in user.items():
        if isinstance(v, dict) and isinstance(defaults.get(k), dict):
            defaults[k].update(v)
        else:
            defaults[k] = v
    return defaults


def api_key(provider: str) -> str | None:
    cfg = providers_config().get(provider, {})
    env_name = cfg.get("key_env")
    if not env_name:
        return None
    val = os.environ.get(env_name)
    return val.strip() if val else None
