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
    """Articles from the last `days` days, newest first (undated last), with watchlist hits,
    CVE IDs, actor names and story id."""
    rows = conn.execute(
        "SELECT a.id, a.title, a.url, a.summary, a.published_at, a.fetched_at, a.story_id,"
        "       s.name AS source, s.category AS category,"
        "       (SELECT group_concat(k.term, ?) FROM article_keywords ak"
        "          JOIN keywords k ON k.id = ak.keyword_id"
        "         WHERE ak.article_id = a.id) AS keywords,"
        "       (SELECT group_concat(ac.cve_id, ?) FROM article_cves ac"
        "         WHERE ac.article_id = a.id) AS cves,"
        "       (SELECT group_concat(ac2.name, ?) FROM article_actors aa"
        "          JOIN actors ac2 ON ac2.id = aa.actor_id"
        "         WHERE aa.article_id = a.id) AS actors"
        "  FROM articles a JOIN sources s ON s.id = a.source_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ?"
        "   AND (? IS NULL OR s.category = ?)"
        "   AND (? IS NULL OR s.name = ?)"
        " ORDER BY (a.published_at IS NULL), COALESCE(a.published_at, a.fetched_at) DESC, a.id DESC"
        " LIMIT ?",
        (_SEP, _SEP, _SEP, _since(days), category, category, source, source, int(limit)),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        for key in ("keywords", "cves", "actors"):
            d[key] = sorted(d[key].split(_SEP)) if d[key] else []
        out.append(d)
    return out


def cve_details(conn: sqlite3.Connection, cve_ids) -> dict:
    """{cve_id: {...}} for the given IDs."""
    out = {}
    for cve_id in set(cve_ids):
        row = conn.execute(
            "SELECT cve_id, cvss_score, cvss_severity, cvss_version, epss, epss_percentile,"
            "       kev_date_added, kev_due_date, kev_ransomware, kev_name, description, cwe"
            "  FROM cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        if row:
            out[cve_id] = dict(row)
    return out


def critical_cves(conn: sqlite3.Connection, days: int = 30, limit: int = 25) -> list:
    """CVEs in the news, ranked: in KEV first, then EPSS, then CVSS, then outlet coverage."""
    rows = conn.execute(
        "SELECT c.cve_id, c.cvss_score, c.cvss_severity, c.epss, c.epss_percentile,"
        "       c.kev_date_added, c.kev_ransomware, COALESCE(c.kev_name, '') AS kev_name,"
        "       COUNT(DISTINCT a.source_id) AS sources, COUNT(DISTINCT a.id) AS articles,"
        "       MAX(COALESCE(a.published_at, a.fetched_at)) AS last_mentioned"
        "  FROM cves c JOIN article_cves ac ON ac.cve_id = c.cve_id"
        "  JOIN articles a ON a.id = ac.article_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ?"
        " GROUP BY c.cve_id"
        " ORDER BY (c.kev_date_added IS NOT NULL) DESC, COALESCE(c.epss, -1) DESC,"
        "          COALESCE(c.cvss_score, -1) DESC, sources DESC, c.cve_id DESC"
        " LIMIT ?",
        (_since(days), int(limit)),
    ).fetchall()
    return [dict(r) for r in rows]


def new_kev_entries(conn: sqlite3.Connection, days: int = 30) -> list:
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    rows = conn.execute(
        "SELECT cve_id, kev_date_added, kev_due_date, kev_vendor, kev_product, kev_name,"
        "       kev_ransomware, cvss_score, epss"
        "  FROM cves WHERE kev_date_added >= ? ORDER BY kev_date_added DESC, cve_id DESC",
        (since,),
    ).fetchall()
    return [dict(r) for r in rows]


def top_actors(conn: sqlite3.Connection, days: int = 30, limit: int = 15) -> list:
    rows = conn.execute(
        "SELECT ac.id, ac.name, ac.mitre_id, ac.country,"
        "       COUNT(DISTINCT a.id) AS articles,"
        "       COUNT(DISTINCT COALESCE(a.story_id, -a.id)) AS stories,"
        "       MAX(COALESCE(a.published_at, a.fetched_at)) AS last_mentioned"
        "  FROM actors ac JOIN article_actors aa ON aa.actor_id = ac.id"
        "  JOIN articles a ON a.id = aa.article_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ?"
        " GROUP BY ac.id ORDER BY stories DESC, articles DESC, last_mentioned DESC LIMIT ?",
        (_since(days), int(limit)),
    ).fetchall()
    return [dict(r) for r in rows]


def intel_status(conn: sqlite3.Connection) -> list:
    rows = conn.execute(
        "SELECT name, last_attempt, last_success, items, last_error FROM intel_sources ORDER BY name"
    ).fetchall()
    return [dict(r) for r in rows]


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
    extra = conn.execute(
        "SELECT (SELECT COUNT(*) FROM fetch_runs) AS runs,"
        "       (SELECT COUNT(*) FROM stories) AS stories,"
        "       (SELECT COUNT(*) FROM cves WHERE cve_id IN (SELECT cve_id FROM article_cves)) AS cves_in_news,"
        "       (SELECT COUNT(*) FROM cves WHERE kev_date_added IS NOT NULL) AS kev_entries,"
        "       (SELECT COUNT(*) FROM actors) AS actors_known,"
        "       (SELECT COUNT(DISTINCT actor_id) FROM article_actors) AS actors_in_news"
    ).fetchone()
    return {**dict(row), **dict(extra)}
