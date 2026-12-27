"""Feed registry: pull curated RSS/API sources, extract article text, gate on quality, store."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import mktime
from typing import Any

import feedparser
import httpx
import trafilatura
from sqlalchemy import select

from .. import config, db
from . import aliases, quality


def report_id_for(url: str) -> str:
    return hashlib.sha1(url.strip().lower().encode()).hexdigest()[:12]


@dataclass
class PullResult:
    accepted: list[str] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    skipped_existing: int = 0
    skipped_filter: int = 0
    errors: list[str] = field(default_factory=list)


def _matches_keywords(entry: Any, include: list[str] | None, exclude: list[str] | None) -> bool:
    hay = " ".join(
        [
            str(entry.get("title", "")),
            str(entry.get("summary", "")),
            " ".join(t.get("term", "") for t in entry.get("tags", []) or []),
        ]
    ).lower()
    if exclude and any(k.lower() in hay for k in exclude):
        return False
    if include:
        return any(k.lower() in hay for k in include)
    return True


def fetch_article(url: str) -> tuple[str, str]:
    """Return (markdown_text, title). Uses trafilatura; falls back to raw httpx."""
    downloaded = trafilatura.fetch_url(url)
    if not downloaded:
        with httpx.Client(timeout=45, follow_redirects=True, headers={"User-Agent": config.settings()["user_agent"]}) as c:
            r = c.get(url)
            r.raise_for_status()
            downloaded = r.text
    text = trafilatura.extract(
        downloaded,
        output_format="markdown",
        include_links=False,
        include_tables=True,
        include_comments=False,
        favor_recall=True,
    ) or ""
    title = ""
    meta = trafilatura.extract_metadata(downloaded)
    if meta and meta.title:
        title = meta.title
    return text, title


def store_report(
    *,
    url: str,
    source: str,
    title: str,
    text: str,
    published: datetime | None,
    source_weight: float,
    force_accept: bool = False,
) -> tuple[db.Report, bool]:
    config.ensure_dirs()
    rid = report_id_for(url or hashlib.sha1(text.encode()).hexdigest())
    threshold = int(config.settings()["quality_threshold"])
    ok, s, reasons = quality.is_technical(text, title, source_weight, threshold)
    accepted = ok or force_accept
    text_path = config.REPORTS_DIR / f"{rid}.md"
    if accepted:
        header = f"# {title}\n\nSource: {source}\nURL: {url}\nPublished: {published.isoformat() if published else 'unknown'}\n\n---\n\n"
        text_path.write_text(header + text, encoding="utf-8")
    with db.session() as s_:
        rep = s_.get(db.Report, rid)
        if rep is None:
            rep = db.Report(id=rid)
            s_.add(rep)
        rep.source = source
        rep.title = title[:500]
        rep.url = url
        rep.published = published
        rep.quality_score = s
        rep.quality_reasons = reasons
        rep.accepted = accepted
        rep.text_path = str(text_path) if accepted else ""
        rep.actors = reasons.get("actors", [])
        rep.families = reasons.get("families", [])
        rep.attack_ids = reasons.get("attack_ids", [])
    return rep, accepted


def add_report(url_or_path: str, source: str = "manual", force: bool = True) -> tuple[db.Report, bool]:
    """Ingest a single report from a URL or a local text/markdown/html file (user trigger)."""
    p = Path(url_or_path).expanduser()
    if p.exists():
        raw = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix.lower() in {".html", ".htm"}:
            text = trafilatura.extract(raw, output_format="markdown", include_tables=True, favor_recall=True) or raw
            meta = trafilatura.extract_metadata(raw)
            title = (meta.title if meta and meta.title else p.stem)
        else:
            text, title = raw, p.stem
            m = re.search(r"^#\s+(.+)$", raw, re.M)
            if m:
                title = m.group(1).strip()
        return store_report(url=f"file://{p.resolve()}", source=source, title=title, text=text, published=None, source_weight=0.8, force_accept=force)
    text, title = fetch_article(url_or_path)
    if not text:
        raise RuntimeError(f"could not extract article text from {url_or_path}")
    return store_report(url=url_or_path, source=source, title=title, text=text, published=None, source_weight=0.8, force_accept=force)


def pull(since_days: int = 2, limit_per_feed: int = 10, only: list[str] | None = None, dry_run: bool = False) -> PullResult:
    """Fetch new entries from every configured RSS feed and store those passing the gate."""
    res = PullResult()
    cutoff = datetime.now(timezone.utc) - timedelta(days=since_days)
    with db.session() as s:
        existing = set(s.execute(select(db.Report.id)).scalars())
    for feed in config.feeds_config():
        if feed.get("kind", "rss") != "rss":
            continue
        if only and not any(o.lower() in feed["name"].lower() for o in only):
            continue
        try:
            parsed = feedparser.parse(feed["url"], agent=config.settings()["user_agent"])
        except Exception as exc:  # network / parse
            res.errors.append(f"{feed['name']}: {exc}")
            continue
        if getattr(parsed, "bozo", 0) and not parsed.entries:
            res.errors.append(f"{feed['name']}: feed unreadable ({getattr(parsed, 'bozo_exception', '')})")
            continue
        taken = 0
        for entry in parsed.entries:
            if taken >= limit_per_feed:
                break
            link = entry.get("link")
            if not link:
                continue
            pub = None
            for k in ("published_parsed", "updated_parsed"):
                if entry.get(k):
                    pub = datetime.fromtimestamp(mktime(entry[k]), tz=timezone.utc)
                    break
            if pub and pub < cutoff:
                continue
            rid = report_id_for(link)
            if rid in existing:
                res.skipped_existing += 1
                continue
            if not _matches_keywords(entry, feed.get("include_keywords"), feed.get("exclude_keywords")):
                res.skipped_filter += 1
                continue
            taken += 1
            if dry_run:
                res.accepted.append(f"[dry-run] {feed['name']}: {entry.get('title')} <{link}>")
                continue
            try:
                text, title = fetch_article(link)
                title = title or entry.get("title", "")
                if not text:
                    res.errors.append(f"{feed['name']}: empty extraction for {link}")
                    continue
                rep, ok = store_report(
                    url=link, source=feed["name"], title=title, text=text, published=pub, source_weight=float(feed.get("weight", 0.7))
                )
                existing.add(rid)
                if ok:
                    res.accepted.append(rid)
                else:
                    res.rejected.append({"id": rid, "source": feed["name"], "title": title, "score": rep.quality_score})
            except Exception as exc:
                res.errors.append(f"{feed['name']}: {link}: {exc}")
    return res


def list_reports(accepted_only: bool = True, limit: int = 200) -> list[db.Report]:
    with db.session() as s:
        q = select(db.Report).order_by(db.Report.fetched_at.desc()).limit(limit)
        if accepted_only:
            q = q.where(db.Report.accepted.is_(True))
        return list(s.execute(q).scalars())


def report_text(rep: db.Report) -> str:
    if rep.text_path and Path(rep.text_path).exists():
        return Path(rep.text_path).read_text(encoding="utf-8")
    return ""
