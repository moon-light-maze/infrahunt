"""Base class for every external data source.

All HTTP goes through Provider.request(), which:
  1. serves from the on-disk response cache when a fresh entry exists (no quota spent),
  2. refuses the call if the quota ledger says the free tier is exhausted,
  3. throttles to the provider's minimum inter-call interval,
  4. retries transient failures a bounded number of times,
  5. records the call (live, cached, or skipped) in the ledger.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select

from .. import config, db
from ..budget import ledger
from ..budget.ledger import MissingKey, ProviderDisabled, QuotaExceeded


@dataclass
class Response:
    status: int
    text: str
    url: str
    cached: bool = False

    def json(self) -> Any:
        if not self.text:
            return None
        try:
            return json.loads(self.text)
        except json.JSONDecodeError:
            return None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Provider:
    name: str = "base"
    base_url: str = ""
    requires_key: bool = False
    default_ttl_hours: float = 24 * 7
    timeout_s: float = 30.0
    cacheable_statuses = (200, 404)
    max_attempts = 3

    def __init__(self) -> None:
        self.cfg = config.providers_config().get(self.name, {})
        self.key = config.api_key(self.name)
        self.requires_key = bool(self.cfg.get("requires_key", self.requires_key))
        self.enabled = bool(self.cfg.get("enabled", True))
        self.ttl_hours = float(self.cfg.get("cache_ttl_hours", self.default_ttl_hours))
        self._client: httpx.Client | None = None

    # ---- availability -------------------------------------------------
    def available(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled in providers.yaml"
        if self.requires_key and not self.key:
            return False, f"missing key ({self.cfg.get('key_env')})"
        return True, "ok"

    def assert_available(self) -> None:
        if not self.enabled:
            raise ProviderDisabled(self.name)
        if self.requires_key and not self.key:
            raise MissingKey(self.name, self.cfg.get("key_env"))

    # ---- hooks subclasses override -------------------------------------
    def auth_headers(self) -> dict[str, str]:
        return {}

    def auth_params(self) -> dict[str, str]:
        return {}

    # ---- transport ------------------------------------------------------
    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                timeout=self.timeout_s,
                headers={"User-Agent": config.settings()["user_agent"], "Accept": "application/json"},
                follow_redirects=True,
            )
        return self._client

    def _cache_key(self, method: str, url: str, params: dict | None, body: Any) -> str:
        blob = json.dumps({"m": method, "u": url, "p": params or {}, "b": body}, sort_keys=True, default=str)
        return hashlib.sha256(f"{self.name}|{blob}".encode()).hexdigest()

    def _cache_get(self, key: str) -> Response | None:
        with db.session() as s:
            row = s.get(db.ProviderCache, key)
            if not row:
                return None
            exp = row.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                return None
            return Response(status=row.status, text=row.body, url=row.url, cached=True)

    def _cache_put(self, key: str, url: str, status: int, text: str, ttl_hours: float) -> None:
        with db.session() as s:
            row = s.get(db.ProviderCache, key)
            expires = datetime.now(timezone.utc) + timedelta(hours=ttl_hours)
            if row:
                row.status, row.body, row.url, row.stored_at, row.expires_at = status, text, url, datetime.now(timezone.utc), expires
            else:
                s.add(db.ProviderCache(key=key, provider=self.name, url=url, status=status, body=text, expires_at=expires))

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        data: Any = None,
        ttl_hours: float | None = None,
        use_cache: bool = True,
    ) -> Response:
        self.assert_available()
        url = path if path.startswith("http") else f"{self.base_url.rstrip('/')}/{path.lstrip('/')}"
        all_params = {**self.auth_params(), **(params or {})}
        # the cache key must not leak the key itself but must vary with identity-neutral params
        key = self._cache_key(method, url, params, json_body if json_body is not None else data)
        if use_cache:
            hit = self._cache_get(key)
            if hit is not None:
                ledger.record(self.name, url, cached=True)
                return hit
        try:
            ledger.check(self.name)
        except QuotaExceeded as exc:
            ledger.record(self.name, url, skipped=True, reason=str(exc))
            raise
        hdrs = {**self.auth_headers(), **(headers or {})}
        last_exc: Exception | None = None
        for attempt in range(1, self.max_attempts + 1):
            ledger.throttle(self.name)
            try:
                resp = self.client.request(method, url, params=all_params or None, headers=hdrs, json=json_body, data=data)
            except httpx.HTTPError as exc:
                last_exc = exc
                continue
            ledger.record(self.name, url)
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                last_exc = httpx.HTTPStatusError(f"{resp.status_code}", request=resp.request, response=resp)
                if attempt < self.max_attempts:
                    import time

                    time.sleep(min(2.0 * attempt, 6.0))
                continue
            out = Response(status=resp.status_code, text=resp.text, url=str(resp.url))
            if use_cache and resp.status_code in self.cacheable_statuses:
                self._cache_put(key, url, resp.status_code, resp.text, ttl_hours or self.ttl_hours)
            return out
        raise RuntimeError(f"{self.name}: request failed after {self.max_attempts} attempts: {last_exc}")

    def get(self, path: str, **kw) -> Response:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> Response:
        return self.request("POST", path, **kw)

    def get_json(self, path: str, **kw) -> Any:
        r = self.get(path, **kw)
        return r.json() if r.ok else None


def cached_rows(provider: str) -> list[db.ProviderCache]:
    """All cached responses for a provider — used by hypothesis backtesting."""
    with db.session() as s:
        return list(s.execute(select(db.ProviderCache).where(db.ProviderCache.provider == provider)).scalars())
