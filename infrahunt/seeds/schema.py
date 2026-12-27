"""Seed file schema — the contract between the /triage-iocs skill and the pivot loop."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

SeedType = Literal[
    "ip", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256",
    "jarm", "ja4s", "ja4x", "ja4", "ja3", "asn", "cve", "attack_technique", "other",
]
Decision = Literal["keep", "drop", "hold"]
Role = Literal[
    # attacker-owned infrastructure roles (pivotable)
    "c2", "payload_host", "phishing_sender", "phishing_domain", "redirector", "exfil",
    "staging", "scanner_source", "operator_registrant", "fingerprint",
    # useful but not infrastructure
    "sample_hash", "victim_infra", "vulnerability", "ttp",
    # false-positive classes
    "benign_reference", "researcher_contact", "vendor_asset", "sandbox_artifact",
    "example_placeholder", "legitimate_service", "unknown",
]

INFRA_ROLES = {"c2", "payload_host", "phishing_sender", "phishing_domain", "redirector", "exfil",
               "staging", "scanner_source", "operator_registrant", "fingerprint"}
NON_KEEP_ROLES = {"benign_reference", "researcher_contact", "vendor_asset", "sandbox_artifact",
                  "example_placeholder", "legitimate_service"}
PIVOTABLE_TYPES = {"ip", "ipv6", "domain", "url", "email", "jarm", "ja4s", "ja4x", "sha256", "sha1", "md5", "asn"}


class SeedItem(BaseModel):
    type: SeedType
    value: str = Field(min_length=2)
    decision: Decision
    role: Role
    actor: str | None = None
    campaign: str | None = None
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    rationale: str = Field(min_length=8, description="Why this decision/role — one or two sentences grounded in the report text.")

    @field_validator("value")
    @classmethod
    def _normalize(cls, v: str) -> str:
        return v.strip().strip("'\"<>").rstrip(".,;")

    @model_validator(mode="after")
    def _consistency(self):
        if self.type in {"domain", "email", "md5", "sha1", "sha256", "jarm", "ja4x", "ja4s", "ja4", "ja3"}:
            self.value = self.value.lower()
        if self.decision == "keep" and self.role in NON_KEEP_ROLES:
            raise ValueError(f"{self.value}: decision=keep is incompatible with role={self.role}; use drop (or hold if unsure)")
        if self.decision == "keep" and self.role == "unknown":
            raise ValueError(f"{self.value}: a kept seed needs a concrete role, not 'unknown'")
        if self.type in {"cve", "attack_technique"} and self.decision == "keep":
            raise ValueError(f"{self.value}: CVE/ATT&CK IDs are context, not seeds; set decision=drop with role=vulnerability/ttp")
        return self


class SeedFile(BaseModel):
    report_id: str
    actors: list[str] = Field(default_factory=list, description="Actor names as the report attributes them (canonical + aliases fine).")
    campaign: str | None = None
    summary: str = Field(min_length=20, description="2-4 sentences: who, what, how, per the report.")
    ttps: list[str] = Field(default_factory=list, description="ATT&CK technique IDs mentioned or implied.")
    items: list[SeedItem]
    triage_notes: str = ""

    @model_validator(mode="after")
    def _dedupe(self):
        seen: set[tuple[str, str]] = set()
        deduped = []
        for it in self.items:
            k = (it.type, it.value)
            if k in seen:
                continue
            seen.add(k)
            deduped.append(it)
        self.items = deduped
        return self

    def kept_infra(self) -> list[SeedItem]:
        return [i for i in self.items if i.decision == "keep" and i.role in INFRA_ROLES and i.type in PIVOTABLE_TYPES]

    def kept_hashes(self) -> list[SeedItem]:
        return [i for i in self.items if i.decision == "keep" and i.type in {"md5", "sha1", "sha256"}]


def json_schema() -> dict:
    return SeedFile.model_json_schema()
