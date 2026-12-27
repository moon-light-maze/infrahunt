"""Worker contract: expand(node) -> candidates, plus the shared run context.

Signal classes (independence for the two-signal rule):
  report        stated in a triaged report
  dns           passive DNS resolution history
  cert          certificate identity (same cert, SAN sibling, SPKI reuse, CT naming match)
  tls_fp        TLS negotiation / cert-generation fingerprint (JARM, JA4S, JA4X)
  hosting       ASN / netblock neighbourhood
  http          redirector response profile (title, favicon, body hash, server header)
  scan          open-port profile / banner from scan archives
  framework     documented C2-framework default artifact
  registration  registrar / nameserver / creation-date pattern
  aggregator    cross-report overlap (ORKL / OTX / ThreatFox)
  malware       contacted by a sample tied to the actor
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from ..budget.ledger import MissingKey, ProviderDisabled, QuotaExceeded

SIGNAL_CLASSES = {"report", "dns", "cert", "tls_fp", "hosting", "http", "scan", "framework", "registration", "aggregator", "malware", "active"}

# Node types that are pivot artifacts rather than hosts. They are always written and never
# counted as findings; hosts reached *through* them collect the signal class.
ARTIFACT_TYPES = {"certificate", "ja4x", "jarm", "ja4s", "spki", "favicon_hash", "body_hash", "title", "asn", "netblock",
                  "registrar", "nameserver", "port_profile", "actor", "report", "malware_family", "pulse", "orkl_report"}


@dataclass
class NodeRef:
    id: str
    type: str
    value: str
    attrs: dict[str, Any] = field(default_factory=dict)
    actor: str | None = None
    report_ids: list[str] = field(default_factory=list)


@dataclass
class Candidate:
    node_type: str
    value: str
    relation: str
    signal_class: str
    provider: str
    worker: str
    summary: str
    via_node: str
    raw: dict[str, Any] = field(default_factory=dict)
    sensor: str = "scan"
    node_attrs: dict[str, Any] = field(default_factory=dict)
    artifact: bool = False
    reverse: bool = False  # edge direction candidate -> via instead of via -> candidate
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    hypothesis_id: str | None = None

    @property
    def node_id(self) -> str:
        return f"{self.node_type}:{self.value}"


class RunContext:
    def __init__(self, *, run_id: int | None, active: bool = False, log: Callable[[str], None] | None = None,
                 allowed_providers: set[str] | None = None) -> None:
        self.run_id = run_id
        self.active = active
        self._log = log or (lambda m: None)
        self.allowed_providers = allowed_providers
        self._providers: dict[str, Any] = {}
        self.skips: dict[str, int] = {}
        self.skip_reasons: dict[str, str] = {}
        self.calls: dict[str, int] = {}

    def log(self, msg: str) -> None:
        self._log(msg)

    def provider(self, name: str):
        if self.allowed_providers is not None and name not in self.allowed_providers:
            self._skip(name, "not in allowed providers for this run")
            return None
        if name in self._providers:
            return self._providers[name]
        from ..providers import registry as preg

        inst = preg.make(name)
        if inst is None:
            self._skip(name, "unknown provider")
            return None
        ok, why = inst.available()
        if not ok:
            self._skip(name, why)
            self._providers[name] = None
            return None
        self._providers[name] = inst
        return inst

    def call(self, provider_name: str, fn: Callable[..., Any], *args: Any, **kw: Any) -> Any:
        """Run a provider method, converting quota/key problems into logged skips."""
        try:
            self.calls[provider_name] = self.calls.get(provider_name, 0) + 1
            return fn(*args, **kw)
        except QuotaExceeded as exc:
            self._skip(provider_name, str(exc))
        except MissingKey as exc:
            self._skip(provider_name, str(exc))
        except ProviderDisabled:
            self._skip(provider_name, "disabled")
        except Exception as exc:  # network errors etc. must not kill the run
            self._skip(provider_name, f"error: {exc.__class__.__name__}: {exc}"[:200])
        return None

    def _skip(self, provider: str, reason: str) -> None:
        self.skips[provider] = self.skips.get(provider, 0) + 1
        self.skip_reasons[provider] = reason
        self.log(f"[skip] {provider}: {reason}")


class Worker:
    name: str = "base"
    signal_class: str = "scan"
    applies_to: set[str] = set()
    description: str = ""
    technique: str = ""
    passive: bool = True

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx

    def expand(self, node: NodeRef) -> list[Candidate]:  # pragma: no cover - abstract
        raise NotImplementedError

    def cand(self, node: NodeRef, node_type: str, value: str, relation: str, *, provider: str, summary: str,
             raw: dict | None = None, signal_class: str | None = None, sensor: str = "scan", artifact: bool = False,
             node_attrs: dict | None = None, reverse: bool = False) -> Candidate:
        return Candidate(
            node_type=node_type, value=value, relation=relation, signal_class=signal_class or self.signal_class,
            provider=provider, worker=self.name, summary=summary, via_node=node.id, raw=raw or {}, sensor=sensor,
            artifact=artifact or node_type in ARTIFACT_TYPES, node_attrs=node_attrs or {}, reverse=reverse,
        )
