"""Read-side queries. Every dashboard number comes from a function here.

Each function is (conn, **params) -> list[dict] | dict so the same code can
back the static JSON build now and a read-only API later (Option C).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from ..models import to_db

_SEP = "\x1f"  # unit separator: can't appear in keyword terms


def _since(days: int) -> str:
    return to_db(datetime.now(timezone.utc) - timedelta(days=days))


def latest_articles(conn: sqlite3.Connection, days: int = 14, limit: int = 2000,
                    category: str | None = None, source: str | None = None) -> list:
    """Articles from the last `days` days, newest first, undated last, with watchlist hits."""
    rows = conn.execute(
        "SELECT a.id, a.title, a.url, a.summary, a.published_at, a.fetched_at,"
        "       s.name AS source, s.category AS category,"
        "       (SELECT group_concat(k.term, ?) FROM article_keywords ak"
        "          JOIN keywords k ON k.id = ak.keyword_id"
        "         WHERE ak.article_id = a.id) AS keywords"
        "  FROM articles a JOIN sources s ON s.id = a.source_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ?"
        "   AND (? IS NULL OR s.category = ?)"
        "   AND (? IS NULL OR s.name = ?)"
        " ORDER BY (a.published_at IS NULL), COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC"
        " LIMIT ?",
        (_SEP, _since(days), category, category, source, source, int(limit)),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["keywords"] = sorted(d["keywords"].split(_SEP)) if d["keywords"] else []
        out.append(d)
    return out


def latest_run(conn: sqlite3.Connection) -> dict | None:
    row = conn.execute(
        "SELECT id, started_at, finished_at, status, articles_new FROM fetch_runs"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return dict(row) if row else None


def source_health(conn: sqlite3.Connection) -> list:
    """Per-source result of the most recent run, for enabled sources."""
    rows = conn.execute(
        "SELECT s.name, s.category, frs.ok, frs.error, frs.items_seen, frs.items_new"
        "  FROM sources s"
        "  LEFT JOIN fetch_run_sources frs"
        "    ON frs.source_id = s.id"
        "   AND frs.run_id = (SELECT MAX(id) FROM fetch_runs)"
        " WHERE s.enabled = 1"
        " ORDER BY s.name COLLATE NOCASE",
    ).fetchall()
    return [dict(r) for r in rows]


def watchlist_hits(conn: sqlite3.Connection, days: int = 14) -> list:
    rows = conn.execute(
        "SELECT k.term, COUNT(*) AS hits"
        "  FROM article_keywords ak"
        "  JOIN keywords k ON k.id = ak.keyword_id"
        "  JOIN articles a ON a.id = ak.article_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ?"
        " GROUP BY k.term ORDER BY hits DESC, k.term",
        (_since(days),),
    ).fetchall()
    return [dict(r) for r in rows]


def database_stats(conn: sqlite3.Connection) -> dict:
    row = conn.execute(
        "SELECT COUNT(*) AS articles,"
        "       MIN(COALESCE(published_at, fetched_at)) AS oldest,"
        "       MAX(COALESCE(published_at, fetched_at)) AS newest"
        "  FROM articles"
    ).fetchone()
    runs = conn.execute("SELECT COUNT(*) FROM fetch_runs").fetchone()[0]
    return {**dict(row), "runs": runs}
