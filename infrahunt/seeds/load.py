"""Validate a triaged seed file and load it into the graph."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from .. import config, db
from ..graph import store
from .schema import INFRA_ROLES, PIVOTABLE_TYPES, SeedFile


def seed_path(report_id: str) -> Path:
    return config.SEEDS_DIR / f"{report_id}.json"


def validate_file(path: Path) -> tuple[SeedFile | None, list[str]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"cannot read/parse {path}: {exc}"]
    try:
        return SeedFile.model_validate(raw), []
    except ValidationError as exc:
        errors = []
        for e in exc.errors():
            loc = ".".join(str(x) for x in e["loc"])
            errors.append(f"{loc}: {e['msg']}")
        return None, errors


def load(report_id: str, path: Path | None = None) -> dict[str, Any]:
    path = path or seed_path(report_id)
    sf, errors = validate_file(path)
    if sf is None:
        return {"ok": False, "errors": errors}
    if sf.report_id != report_id:
        return {"ok": False, "errors": [f"report_id in file ({sf.report_id}) != {report_id}"]}

    summary = {"ok": True, "kept_infra": 0, "kept_hashes": 0, "held": 0, "dropped": 0, "errors": []}
    with db.session() as s:
        rep = s.get(db.Report, report_id)
        if rep is None:
            return {"ok": False, "errors": [f"no report {report_id} in database"]}
        rep.triaged_at = datetime.now(timezone.utc)
        if sf.actors:
            rep.actors = sorted(set(rep.actors or []) | set(sf.actors))
        if sf.ttps:
            rep.attack_ids = sorted(set(rep.attack_ids or []) | set(sf.ttps))

        report_node = store.upsert_node(s, "report", report_id, status="confirmed", ownership="operator_artifact", tier=None,
                                        attrs={"title": rep.title, "source": rep.source, "url": rep.url, "summary": sf.summary,
                                               "campaign": sf.campaign, "ttps": sf.ttps})
        actor_nodes = []
        for a in sf.actors:
            an = store.upsert_node(s, "actor", a, status="confirmed", ownership="operator_artifact", tier=3)
            actor_nodes.append(an)
            e = store.upsert_edge(s, report_node.id, an.id, "reports_on", signal_class="report", sensor="report", report_id=report_id)
            store.add_evidence(s, e, provider="report", worker="triage", signal="attribution", summary=f"{rep.source}: {rep.title}")

        for item in sf.items:
            existing = s.execute(
                select(db.Seed).where(db.Seed.report_id == report_id, db.Seed.node_type == item.type, db.Seed.value == item.value)
            ).scalar_one_or_none()
            if existing is None:
                existing = db.Seed(report_id=report_id, node_type=item.type, value=item.value)
                s.add(existing)
            existing.decision, existing.role, existing.actor = item.decision, item.role, item.actor
            existing.campaign, existing.confidence, existing.rationale = item.campaign, item.confidence, item.rationale

            if item.decision == "drop":
                summary["dropped"] += 1
                continue
            if item.decision == "hold":
                summary["held"] += 1
                continue
            if item.type in {"md5", "sha1", "sha256"}:
                summary["kept_hashes"] += 1
            elif item.role in INFRA_ROLES and item.type in PIVOTABLE_TYPES:
                summary["kept_infra"] += 1
            else:
                continue
            node = store.upsert_node(
                s, item.type, item.value, status="seed",
                ownership=store.ROLE_OWNERSHIP.get(item.role, "ambiguous"), tier=store.ROLE_TIER.get(item.role),
                attrs={"role": item.role, "seed_confidence": item.confidence},
            )
            e = store.upsert_edge(s, node.id, report_node.id, "mentioned_in", signal_class="report", sensor="report", report_id=report_id)
            store.add_evidence(s, e, provider="report", worker="triage", signal=item.role, summary=item.rationale,
                               raw={"confidence": item.confidence, "campaign": item.campaign})
            actor_name = item.actor or (sf.actors[0] if sf.actors else None)
            if actor_name:
                an = store.upsert_node(s, "actor", actor_name, status="confirmed", ownership="operator_artifact", tier=3)
                e2 = store.upsert_edge(s, node.id, an.id, "attributed_to", signal_class="report", sensor="report", report_id=report_id)
                store.add_evidence(s, e2, provider="report", worker="triage", signal="attribution", summary=item.rationale)
    return summary


def load_all(only_untriaged: bool = True) -> list[dict[str, Any]]:
    out = []
    for p in sorted(config.SEEDS_DIR.glob("*.json")):
        rid = p.stem
        with db.session() as s:
            rep = s.get(db.Report, rid)
            if rep is None or (only_untriaged and rep.triaged_at is not None):
                continue
        r = load(rid, p)
        r["report_id"] = rid
        out.append(r)
    return out
