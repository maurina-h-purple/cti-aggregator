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
    since = (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()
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


# ---------------------------------------------------------------------------
# Phase 3: dashboard analytics. Time series are bucketed by *local* calendar
# day (the machine's time zone), so "today" matches the viewer's clock.

from collections import Counter, defaultdict  # noqa: E402

from ..models import from_db  # noqa: E402
from . import trends as _trends  # noqa: E402

def _local_day(value: str) -> str:
    return from_db(value).astimezone().strftime("%Y-%m-%d")


def day_axis(days: int) -> list:
    """The last `days` local calendar days, oldest first, ending today."""
    today = datetime.now().astimezone().date()
    return [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]


def _window(days: int, offset: int = 0) -> tuple:
    now = datetime.now(timezone.utc)
    return (to_db(now - timedelta(days=days + offset)), to_db(now - timedelta(days=offset)))


def kpis(conn: sqlite3.Connection, days: int) -> dict:
    """Headline numbers for the window and for the window just before it (for deltas)."""
    def measure(offset):
        start, end = _window(days, offset)
        row = conn.execute(
            "SELECT COUNT(*) AS articles,"
            "       COUNT(DISTINCT a.story_id) AS stories,"
            "       COUNT(DISTINCT ac.cve_id) AS cves,"
            "       COUNT(DISTINCT aa.actor_id) AS actors,"
            "       COUNT(DISTINCT CASE WHEN ak.article_id IS NOT NULL THEN a.story_id END) AS alert_stories"
            "  FROM articles a"
            "  LEFT JOIN article_cves ac ON ac.article_id = a.id"
            "  LEFT JOIN article_actors aa ON aa.article_id = a.id"
            "  LEFT JOIN article_keywords ak ON ak.article_id = a.id"
            " WHERE COALESCE(a.published_at, a.fetched_at) >= ? AND COALESCE(a.published_at, a.fetched_at) < ?",
            (start, end),
        ).fetchone()
        # Same day boundary as new_kev_entries: dates on/after (today - days).
        today = datetime.now(timezone.utc).date()
        kev = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE kev_date_added >= ? AND kev_date_added < ?",
            ((today - timedelta(days=days + offset)).isoformat(),
             (today - timedelta(days=offset) + timedelta(days=1 if offset == 0 else 0)).isoformat()),
        ).fetchone()[0]
        return {**dict(row), "kev_added": kev}

    oldest = conn.execute("SELECT MIN(COALESCE(published_at, fetched_at)) FROM articles").fetchone()[0]
    previous_start = _window(days, days)[0]
    return {"days": days, "current": measure(0), "previous": measure(days),
            # False while history doesn't reach back to the start of the previous window,
            # so a delta would only compare against missing data.
            "previous_complete": bool(oldest) and oldest <= previous_start}


def volume_daily(conn: sqlite3.Connection, days: int) -> dict:
    """Articles per local day per source category, plus stories per day."""
    axis = day_axis(days)
    rows = conn.execute(
        "SELECT COALESCE(a.published_at, a.fetched_at) AS t, s.category, a.story_id FROM articles a"
        "  JOIN sources s ON s.id = a.source_id WHERE COALESCE(a.published_at, a.fetched_at) >= ?",
        (to_db(datetime.now(timezone.utc) - timedelta(days=days + 1)),),
    ).fetchall()
    counts = defaultdict(Counter)
    stories = defaultdict(set)
    for r in rows:
        day = _local_day(r["t"])
        if day in axis:
            counts[r["category"]][day] += 1
            stories[day].add(r["story_id"])
    categories = sorted(counts, key=lambda c: -sum(counts[c].values()))
    return {
        "days": axis,
        "categories": categories,
        "series": {c: [counts[c][d] for d in axis] for c in categories},
        "stories": [len(stories[d]) for d in axis],
    }


def trending_terms(conn: sqlite3.Connection, days: int = 7, baseline_multiple: int = 4,
                   limit: int = 15) -> dict:
    """Terms whose share of stories in the last `days` is well above the previous
    `days * baseline_multiple` days. Falls back to most-mentioned while history is thin."""
    def rows(start, end):
        return conn.execute(
            "SELECT a.story_id, a.title, COALESCE(a.published_at, a.fetched_at) AS t, a.url FROM articles a"
            " WHERE COALESCE(a.published_at, a.fetched_at) >= ? AND COALESCE(a.published_at, a.fetched_at) < ? AND a.story_id IS NOT NULL", (start, end)
        ).fetchall()

    recent = rows(*_window(days))
    base = rows(*_window(days * baseline_multiple, days))
    r_terms, surface = _trends.collect((r["story_id"], r["title"]) for r in recent)
    b_terms, _ = _trends.collect((r["story_id"], r["title"]) for r in base)
    n_recent = len({r["story_id"] for r in recent})
    n_base = len({r["story_id"] for r in base})
    min_count = 3 if days <= 7 else 5
    ranked = _trends.trending(r_terms, b_terms, n_recent, n_base, min_count, limit=limit)

    axis = day_axis(days)
    story_day, story_title = {}, {}
    for r in sorted(recent, key=lambda r: r["t"]):
        story_day.setdefault(r["story_id"], _local_day(r["t"]))
        story_title[r["story_id"]] = (r["title"], r["url"])  # newest article wins
    oldest = conn.execute("SELECT MIN(COALESCE(a.published_at, a.fetched_at)) FROM articles a").fetchone()[0]
    out = []
    for t in ranked:
        sids = r_terms[t["term"]]
        per_day = Counter(story_day[s] for s in sids)
        examples = sorted(sids, reverse=True)[:3]
        out.append({
            "term": surface[t["term"]].most_common(1)[0][0],
            "count": t["count"], "baseline_count": t["baseline_count"],
            "lift": round(t["lift"], 2), "share": round(t["share"], 4),
            "baseline_share": round(t["baseline_share"], 4),
            "series": [per_day[d] for d in axis],
            "examples": [{"title": story_title[s][0], "url": story_title[s][1]} for s in examples],
        })
    return {
        "days": days, "baseline_days": days * baseline_multiple, "axis": axis,
        "stories": n_recent, "baseline_stories": n_base,
        "baseline_ready": _trends.baseline_ready(n_recent, n_base),
        "history_days": (datetime.now(timezone.utc) - from_db(oldest)).days if oldest else 0,
        "terms": out,
    }


def actor_activity(conn: sqlite3.Connection, days: int = 30, limit: int = 15) -> dict:
    """Most active actors (by distinct stories) with a per-day story series and latest story."""
    axis = day_axis(days)
    top = top_actors(conn, days, limit)
    out = []
    for a in top:
        rows = conn.execute(
            "SELECT a.story_id, COALESCE(a.published_at, a.fetched_at) AS t, a.title, a.url FROM articles a"
            "  JOIN article_actors aa ON aa.article_id = a.id"
            " WHERE aa.actor_id = ? AND COALESCE(a.published_at, a.fetched_at) >= ? ORDER BY t DESC",
            (a["id"], _since(days)),
        ).fetchall()
        per_day = defaultdict(set)
        for r in rows:
            per_day[_local_day(r["t"])].add(r["story_id"])
        out.append({**a, "series": [len(per_day[d]) for d in axis],
                    "latest": {"title": rows[0]["title"], "url": rows[0]["url"]} if rows else None})
    return {"days": days, "axis": axis, "actors": out}


def critical_cves_detail(conn: sqlite3.Connection, days: int = 30, limit: int = 25) -> list:
    """critical_cves plus a short description and the newest article mentioning each CVE."""
    out = []
    for c in critical_cves(conn, days, limit):
        extra = conn.execute(
            "SELECT c.kev_due_date, c.cvss_version, c.cwe,"
            "       COALESCE(c.kev_name, substr(c.description, 1, 200)) AS summary,"
            "      (SELECT a.title FROM articles a JOIN article_cves ac ON ac.article_id = a.id"
            "        WHERE ac.cve_id = c.cve_id ORDER BY COALESCE(a.published_at, a.fetched_at) DESC LIMIT 1) AS article_title,"
            "      (SELECT a.url FROM articles a JOIN article_cves ac ON ac.article_id = a.id"
            "        WHERE ac.cve_id = c.cve_id ORDER BY COALESCE(a.published_at, a.fetched_at) DESC LIMIT 1) AS article_url"
            "  FROM cves c WHERE c.cve_id = ?", (c["cve_id"],)
        ).fetchone()
        out.append({**c, **dict(extra)})
    return out


def new_kev_detail(conn: sqlite3.Connection, days: int = 30) -> list:
    out = []
    for k in new_kev_entries(conn, days):
        n = conn.execute("SELECT COUNT(*) FROM article_cves WHERE cve_id = ?", (k["cve_id"],)).fetchone()[0]
        out.append({**k, "in_news": n})
    return out


def watchlist_daily(conn: sqlite3.Connection, days: int = 30) -> dict:
    """Watchlist hits (distinct stories) per term, newest window."""
    rows = conn.execute(
        "SELECT k.term, COUNT(DISTINCT a.story_id) AS stories, COUNT(*) AS articles"
        "  FROM article_keywords ak JOIN keywords k ON k.id = ak.keyword_id"
        "  JOIN articles a ON a.id = ak.article_id"
        " WHERE COALESCE(a.published_at, a.fetched_at) >= ? GROUP BY k.term ORDER BY stories DESC, k.term",
        (_since(days),),
    ).fetchall()
    configured = [r[0] for r in conn.execute("SELECT term FROM keywords ORDER BY term")]
    hits = {r["term"]: dict(r) for r in rows}
    return {"days": days,
            "terms": [hits.get(t, {"term": t, "stories": 0, "articles": 0}) for t in configured]}


def source_health_detail(conn: sqlite3.Connection, days: int = 7) -> list:
    """Latest result per enabled source plus success rate and last success over `days`."""
    out = []
    for h in source_health(conn):
        row = conn.execute(
            "SELECT COUNT(*) AS runs, SUM(frs.ok) AS ok_runs,"
            "       MAX(CASE WHEN frs.ok = 1 THEN fr.started_at END) AS last_success"
            "  FROM fetch_run_sources frs JOIN fetch_runs fr ON fr.id = frs.run_id"
            "  JOIN sources s ON s.id = frs.source_id"
            " WHERE s.name = ? AND fr.started_at >= ?", (h["name"], _since(days))
        ).fetchone()
        runs = row["runs"] or 0
        out.append({**h, "runs": runs, "ok_runs": row["ok_runs"] or 0,
                    "success_rate": round((row["ok_runs"] or 0) / runs, 3) if runs else None,
                    "last_success": row["last_success"]})
    return out
