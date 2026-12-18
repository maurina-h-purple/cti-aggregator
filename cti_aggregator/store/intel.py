"""Database operations for threat-intel reference data. All SQL parameterized."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from ..models import to_db


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------- refresh bookkeeping ----------

def source_state(conn: sqlite3.Connection, name: str) -> dict:
    row = conn.execute("SELECT * FROM intel_sources WHERE name = ?", (name,)).fetchone()
    return dict(row) if row else {}


def is_due(conn: sqlite3.Connection, name: str, hours: int) -> bool:
    last = source_state(conn, name).get("last_attempt")
    return last is None or last < to_db(_now() - timedelta(hours=hours))


def record_attempt(conn, name: str, *, ok: bool, error: str | None = None, etag=None,
                   last_modified=None, content_hash=None, items=None) -> None:
    now = to_db(_now())
    conn.execute(
        "INSERT INTO intel_sources (name, last_attempt) VALUES (?, ?)"
        " ON CONFLICT(name) DO UPDATE SET last_attempt = excluded.last_attempt",
        (name, now),
    )
    if ok:
        conn.execute(
            "UPDATE intel_sources SET last_success = ?, last_error = NULL,"
            " etag = COALESCE(?, etag), last_modified = COALESCE(?, last_modified),"
            " content_hash = COALESCE(?, content_hash), items = COALESCE(?, items)"
            " WHERE name = ?",
            (now, etag, last_modified, content_hash, items, name),
        )
    else:
        conn.execute("UPDATE intel_sources SET last_error = ? WHERE name = ?", (error, name))


# ---------- CVEs ----------

def ensure_cve(conn: sqlite3.Connection, cve_id: str) -> None:
    conn.execute("INSERT OR IGNORE INTO cves (cve_id, first_seen) VALUES (?, ?)",
                 (cve_id, to_db(_now())))


def upsert_kev(conn: sqlite3.Connection, entries: list) -> int:
    """Mirror the KEV catalog. CVEs that left the catalog have their KEV fields cleared."""
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS kev_ids (cve_id TEXT PRIMARY KEY)")
    conn.execute("DELETE FROM kev_ids")
    for e in entries:
        ensure_cve(conn, e["cve_id"])
        conn.execute(
            "UPDATE cves SET kev_date_added = ?, kev_due_date = ?, kev_vendor = ?, kev_product = ?,"
            " kev_name = ?, kev_description = ?, kev_ransomware = ? WHERE cve_id = ?",
            (e["date_added"], e["due_date"], e["vendor"], e["product"], e["name"],
             e["description"], e["ransomware"], e["cve_id"]),
        )
        conn.execute("INSERT OR IGNORE INTO kev_ids (cve_id) VALUES (?)", (e["cve_id"],))
    conn.execute(
        "UPDATE cves SET kev_date_added = NULL, kev_due_date = NULL, kev_vendor = NULL,"
        " kev_product = NULL, kev_name = NULL, kev_description = NULL, kev_ransomware = NULL"
        " WHERE kev_date_added IS NOT NULL AND cve_id NOT IN (SELECT cve_id FROM kev_ids)"
    )
    return len(entries)


def cves_needing_epss(conn, kev_days: int, refresh_hours: int) -> list:
    stale = to_db(_now() - timedelta(hours=refresh_hours))
    kev_since = (_now() - timedelta(days=kev_days)).strftime("%Y-%m-%d")
    rows = conn.execute(
        "SELECT cve_id FROM cves"
        " WHERE (cve_id IN (SELECT cve_id FROM article_cves) OR kev_date_added >= ?)"
        "   AND (epss_checked_at IS NULL OR epss_checked_at < ?)"
        " ORDER BY cve_id",
        (kev_since, stale),
    ).fetchall()
    return [r[0] for r in rows]


def update_epss(conn, scores: dict, checked: list) -> None:
    now = to_db(_now())
    for cve_id in checked:
        score = scores.get(cve_id)
        if score:
            conn.execute(
                "UPDATE cves SET epss = ?, epss_percentile = ?, epss_date = ?, epss_checked_at = ?"
                " WHERE cve_id = ?", (score[0], score[1], score[2], now, cve_id))
        else:
            conn.execute("UPDATE cves SET epss_checked_at = ? WHERE cve_id = ?", (now, cve_id))


def cves_needing_nvd(conn, limit: int, unscored_hours: int, scored_days: int) -> list:
    """News-mentioned CVEs never checked, unscored and stale, or scored and very stale. Newest first."""
    unscored_cut = to_db(_now() - timedelta(hours=unscored_hours))
    scored_cut = to_db(_now() - timedelta(days=scored_days))
    rows = conn.execute(
        "SELECT cve_id FROM cves"
        " WHERE cve_id IN (SELECT cve_id FROM article_cves)"
        "   AND (nvd_checked_at IS NULL"
        "        OR (cvss_score IS NULL AND nvd_checked_at < ?)"
        "        OR nvd_checked_at < ?)"
        " ORDER BY (nvd_checked_at IS NOT NULL), first_seen DESC LIMIT ?",
        (unscored_cut, scored_cut, int(limit)),
    ).fetchall()
    return [r[0] for r in rows]


def update_nvd(conn, cve_id: str, rec: dict | None) -> None:
    now = to_db(_now())
    if rec is None:  # NVD doesn't know it (yet)
        conn.execute("UPDATE cves SET nvd_checked_at = ?, nvd_status = COALESCE(nvd_status, 'Not in NVD')"
                     " WHERE cve_id = ?", (now, cve_id))
        return
    conn.execute(
        "UPDATE cves SET description = ?, cvss_score = ?, cvss_severity = ?, cvss_version = ?,"
        " cvss_type = ?, cwe = ?, nvd_status = ?, nvd_published = ?, nvd_checked_at = ?"
        " WHERE cve_id = ?",
        (rec["description"], rec["cvss_score"], rec["cvss_severity"], rec["cvss_version"],
         rec["cvss_type"], rec["cwe"], rec["status"], rec["published"], now, cve_id),
    )


# ---------- actors ----------

def replace_actors(conn: sqlite3.Connection, actors: list) -> int:
    """Replace the actor catalog (article matches are rebuilt by the caller)."""
    conn.execute("DELETE FROM actors")
    for a in actors:
        cur = conn.execute(
            "INSERT INTO actors (name, mitre_id, country, description, source) VALUES (?, ?, ?, ?, ?)",
            (a["name"], a["mitre_id"], a["country"], a["description"], a["source"]),
        )
        actor_id = cur.lastrowid
        for alias, mode in a["aliases"].items():
            conn.execute("INSERT OR IGNORE INTO actor_aliases (actor_id, alias, match_mode)"
                         " VALUES (?, ?, ?)", (actor_id, alias, mode))
    return len(actors)


def load_aliases(conn: sqlite3.Connection) -> list:
    rows = conn.execute("SELECT actor_id, alias, match_mode FROM actor_aliases").fetchall()
    return [(r["actor_id"], r["alias"], r["match_mode"]) for r in rows]
