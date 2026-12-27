"""Per-provider quota ledger.

Free tiers, not compute, cap how often pivots can run. Every outbound call is
recorded here; a call that would exceed a configured window limit is refused
with QuotaExceeded and logged as skipped so the dashboard can show what was
left on the table.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select

from .. import config, db


class QuotaExceeded(Exception):
    def __init__(self, provider: str, window: str, used: int, limit: int):
        self.provider, self.window, self.used, self.limit = provider, window, used, limit
        super().__init__(f"{provider}: {used}/{limit} calls used in current {window}")


class MissingKey(Exception):
    def __init__(self, provider: str, env_name: str | None):
        self.provider, self.env_name = provider, env_name
        super().__init__(f"{provider}: no API key (set {env_name or 'key_env in providers.yaml'})")


class ProviderDisabled(Exception):
    pass


_last_call: dict[str, float] = {}


def window_start(window: str, now: datetime | None = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    if window == "minute":
        return now - timedelta(seconds=60)
    if window == "hour":
        return now - timedelta(hours=1)
    if window == "day":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    if window == "month":
        return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    raise ValueError(f"unknown window {window!r}")


def limits_for(provider: str) -> list[dict[str, Any]]:
    return config.providers_config().get(provider, {}).get("limits", []) or []


def calls_in_window(provider: str, window: str) -> int:
    start = window_start(window)
    with db.session() as s:
        n = s.execute(
            select(func.count(db.QuotaLedger.id)).where(
                db.QuotaLedger.provider == provider,
                db.QuotaLedger.called_at >= start,
                db.QuotaLedger.cached.is_(False),
                db.QuotaLedger.skipped.is_(False),
            )
        ).scalar_one()
    return int(n or 0)


def check(provider: str) -> None:
    """Raise QuotaExceeded if one more live call would breach any window limit."""
    for lim in limits_for(provider):
        window, cap = lim["window"], int(lim["calls"])
        used = calls_in_window(provider, window)
        if used + 1 > cap:
            raise QuotaExceeded(provider, window, used, cap)


def throttle(provider: str) -> None:
    """Sleep so consecutive live calls respect min_interval_s."""
    min_interval = float(config.providers_config().get(provider, {}).get("min_interval_s", 0) or 0)
    last = _last_call.get(provider)
    if last is not None and min_interval > 0:
        wait = min_interval - (time.monotonic() - last)
        if wait > 0:
            time.sleep(wait)
    _last_call[provider] = time.monotonic()


def record(provider: str, endpoint: str = "", *, cached: bool = False, skipped: bool = False, reason: str = "") -> None:
    with db.session() as s:
        s.add(db.QuotaLedger(provider=provider, endpoint=endpoint[:500], cached=cached, skipped=skipped, reason=reason[:200]))


def usage(provider: str) -> list[dict[str, Any]]:
    out = []
    for lim in limits_for(provider):
        used = calls_in_window(provider, lim["window"])
        out.append({"window": lim["window"], "used": used, "limit": int(lim["calls"]), "remaining": max(0, int(lim["calls"]) - used)})
    return out


def usage_all() -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    cfg = config.providers_config()
    with db.session() as s:
        skipped_rows = s.execute(
            select(db.QuotaLedger.provider, func.count(db.QuotaLedger.id))
            .where(db.QuotaLedger.skipped.is_(True))
            .group_by(db.QuotaLedger.provider)
        ).all()
        cached_rows = s.execute(
            select(db.QuotaLedger.provider, func.count(db.QuotaLedger.id))
            .where(db.QuotaLedger.cached.is_(True))
            .group_by(db.QuotaLedger.provider)
        ).all()
        live_rows = s.execute(
            select(db.QuotaLedger.provider, func.count(db.QuotaLedger.id))
            .where(db.QuotaLedger.cached.is_(False), db.QuotaLedger.skipped.is_(False))
            .group_by(db.QuotaLedger.provider)
        ).all()
    skipped = dict(skipped_rows)
    cached = dict(cached_rows)
    live = dict(live_rows)
    for name, pcfg in cfg.items():
        result[name] = {
            "requires_key": bool(pcfg.get("requires_key", False)),
            "has_key": bool(config.api_key(name)) if pcfg.get("requires_key") else True,
            "enabled": bool(pcfg.get("enabled", True)),
            "windows": usage(name),
            "skipped_total": int(skipped.get(name, 0)),
            "cached_total": int(cached.get(name, 0)),
            "live_total": int(live.get(name, 0)),
            "notes": pcfg.get("notes", ""),
        }
    return result
