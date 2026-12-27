"""SQLite schema (SQLAlchemy 2.0) and session helpers.

Confidence is never stored: it is computed from edges/evidence at read time
(see graph/confidence.py). Nodes are retired, never deleted.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from . import config


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String, primary_key=True)  # short sha of url/content
    source: Mapped[str] = mapped_column(String, index=True)
    title: Mapped[str] = mapped_column(String, default="")
    url: Mapped[str] = mapped_column(String, default="", index=True)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    quality_score: Mapped[int] = mapped_column(Integer, default=0)
    quality_reasons: Mapped[dict] = mapped_column(JSON, default=dict)
    accepted: Mapped[bool] = mapped_column(Boolean, default=True)
    text_path: Mapped[str] = mapped_column(String, default="")
    actors: Mapped[list] = mapped_column(JSON, default=list)
    families: Mapped[list] = mapped_column(JSON, default=list)
    attack_ids: Mapped[list] = mapped_column(JSON, default=list)
    extracted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Seed(Base):
    __tablename__ = "seeds"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("reports.id"), index=True)
    node_type: Mapped[str] = mapped_column(String)
    value: Mapped[str] = mapped_column(String, index=True)
    decision: Mapped[str] = mapped_column(String)  # keep | drop | hold
    role: Mapped[str] = mapped_column(String)
    actor: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    campaign: Mapped[str | None] = mapped_column(String, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    rationale: Mapped[str] = mapped_column(Text, default="")
    loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (UniqueConstraint("report_id", "node_type", "value", name="uq_seed"),)


class Node(Base):
    __tablename__ = "nodes"
    id: Mapped[str] = mapped_column(String, primary_key=True)  # "type:value"
    type: Mapped[str] = mapped_column(String, index=True)
    value: Mapped[str] = mapped_column(String, index=True)
    tier: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 1 victim, 2 control, 3 operator
    ownership: Mapped[str] = mapped_column(String, default="ambiguous", index=True)
    status: Mapped[str] = mapped_column(String, default="probable", index=True)  # seed|probable|confirmed|retired|benign
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)
    notes: Mapped[str] = mapped_column(Text, default="")


class Edge(Base):
    __tablename__ = "edges"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    src: Mapped[str] = mapped_column(ForeignKey("nodes.id"), index=True)
    dst: Mapped[str] = mapped_column(ForeignKey("nodes.id"), index=True)
    relation: Mapped[str] = mapped_column(String, index=True)
    signal_class: Mapped[str] = mapped_column(String, default="")  # independence class
    sensor: Mapped[str] = mapped_column(String, default="scan")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    corroborating_signals: Mapped[list] = mapped_column(JSON, default=list)
    hypothesis_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    report_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="edge", cascade="all, delete-orphan")
    __table_args__ = (UniqueConstraint("src", "dst", "relation", name="uq_edge"),)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    edge_id: Mapped[int] = mapped_column(ForeignKey("edges.id"), index=True)
    provider: Mapped[str] = mapped_column(String)
    worker: Mapped[str] = mapped_column(String, default="")
    signal: Mapped[str] = mapped_column(String, default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    edge: Mapped[Edge] = relationship(back_populates="evidence")


class Lead(Base):
    """Single-signal candidate held for corroboration on a later run."""

    __tablename__ = "leads"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_type: Mapped[str] = mapped_column(String)
    value: Mapped[str] = mapped_column(String, index=True)
    via_node: Mapped[str] = mapped_column(String, index=True)
    relation: Mapped[str] = mapped_column(String)
    signal_class: Mapped[str] = mapped_column(String)
    provider: Mapped[str] = mapped_column(String)
    worker: Mapped[str] = mapped_column(String)
    summary: Mapped[str] = mapped_column(Text, default="")
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    hypothesis_id: Mapped[str | None] = mapped_column(String, nullable=True)
    report_id: Mapped[str | None] = mapped_column(String, nullable=True)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String, default="held", index=True)  # held|promoted|dismissed|benign
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    retests: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (UniqueConstraint("node_type", "value", "via_node", "relation", name="uq_lead"),)


class Hypothesis(Base):
    __tablename__ = "hypotheses"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    actor: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    statement: Mapped[str] = mapped_column(Text, default="")
    workers: Mapped[list] = mapped_column(JSON, default=list)
    query: Mapped[dict] = mapped_column(JSON, default=dict)
    schedule: Mapped[str] = mapped_column(String, default="on_demand")
    version: Mapped[int] = mapped_column(Integer, default=1)
    requires_signals: Mapped[int] = mapped_column(Integer, default=2)
    auto: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    backtest_precision: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source_path: Mapped[str] = mapped_column(String, default="")


class HypothesisRun(Base):
    __tablename__ = "hypothesis_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hypothesis_id: Mapped[str] = mapped_column(ForeignKey("hypotheses.id"), index=True)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    candidates: Mapped[int] = mapped_column(Integer, default=0)
    corroborated: Mapped[int] = mapped_column(Integer, default=0)
    benign: Mapped[int] = mapped_column(Integer, default=0)
    held: Mapped[int] = mapped_column(Integer, default=0)
    skipped_quota: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    report_ids: Mapped[list] = mapped_column(JSON, default=list)
    active_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    max_hops: Mapped[int] = mapped_column(Integer, default=3)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    log: Mapped[list] = mapped_column(JSON, default=list)


class QuotaLedger(Base):
    __tablename__ = "quota_ledger"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String, index=True)
    called_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    endpoint: Mapped[str] = mapped_column(String, default="")
    cached: Mapped[bool] = mapped_column(Boolean, default=False)
    skipped: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str] = mapped_column(String, default="")


class ProviderCache(Base):
    __tablename__ = "provider_cache"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    provider: Mapped[str] = mapped_column(String, index=True)
    url: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[int] = mapped_column(Integer, default=200)
    body: Mapped[str] = mapped_column(Text, default="")
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Burn(Base):
    """A hypothesis stopped hitting while its actor stayed visible: dates a rotation."""

    __tablename__ = "burns"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hypothesis_id: Mapped[str] = mapped_column(String, index=True)
    actor: Mapped[str | None] = mapped_column(String, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    changed_attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    stable_attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String, default="open")  # open|resolved
    suggested_hypothesis: Mapped[str] = mapped_column(Text, default="")


_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def engine():
    global _engine, _SessionLocal
    if _engine is None:
        config.ensure_dirs()
        _engine = create_engine(f"sqlite:///{config.DB_PATH}", future=True)

        @event.listens_for(_engine, "connect")
        def _pragmas(dbapi_conn, _):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(_engine)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _engine


@contextmanager
def session() -> Iterator[Session]:
    engine()
    assert _SessionLocal is not None
    s = _SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def node_id(node_type: str, value: str) -> str:
    return f"{node_type}:{value}"


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, sort_keys=True)
