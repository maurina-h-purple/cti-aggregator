"""Write-side database operations used by the fetcher.

Every statement is parameterized. Callers wrap related writes in
db.transaction() so a crash never leaves half-written data.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..enrich.cves import extract_cves
from ..enrich.keywords import compile_keywords, match_keywords
from ..enrich.sanitize import canonical_url
from ..enrich.stories import Doc, StoryIndex, best_match, title_tokens
from ..models import Item, from_db, to_db
from . import intel as intel_store

ENRICH_VERSION = 1  # bump when CVE/actor extraction logic changes to re-process stored articles


def _now() -> str:
    return to_db(datetime.now(timezone.utc))


# ---------- sources ----------

def sync_sources(conn: sqlite3.Connection, sources) -> dict:
    """Mirror the config's source list into the DB. Returns {name: id} for enabled sources.

    Sources removed from the config are disabled, not deleted, so their
    articles keep their history.
    """
    now = _now()
    conn.execute("UPDATE sources SET enabled = 0")
    for src in sources:
        conn.execute(
            "INSERT INTO sources (name, url, category, enabled, added_at, updated_at)"
            " VALUES (?, ?, ?, 1, ?, ?)"
            " ON CONFLICT(name) DO UPDATE SET url = excluded.url,"
            " category = excluded.category, enabled = 1, updated_at = excluded.updated_at",
            (src["name"], src["url"], src["category"], now, now),
        )
    rows = conn.execute("SELECT id, name FROM sources WHERE enabled = 1").fetchall()
    return {r["name"]: r["id"] for r in rows}


# ---------- runs ----------

def start_run(conn: sqlite3.Connection) -> int:
    cur = conn.execute("INSERT INTO fetch_runs (started_at) VALUES (?)", (_now(),))
    return int(cur.lastrowid)


def record_source_result(conn, run_id: int, source_id: int, ok: bool,
                         error: str | None, seen: int, new: int) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO fetch_run_sources"
        " (run_id, source_id, ok, error, items_seen, items_new) VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, source_id, 1 if ok else 0, error, seen, new),
    )


def finish_run(conn, run_id: int, status: str, articles_new: int) -> None:
    conn.execute(
        "UPDATE fetch_runs SET finished_at = ?, status = ?, articles_new = ? WHERE id = ?",
        (_now(), status, articles_new, run_id),
    )


# ---------- articles ----------

def insert_articles(conn: sqlite3.Connection, source_id: int, items: list) -> list:
    """Insert new articles; already-known URLs are ignored. Returns the new article ids."""
    new_ids = []
    for it in items:
        cur = conn.execute(
            "INSERT INTO articles (source_id, url, url_canonical, title, summary,"
            " published_at, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(url_canonical) DO NOTHING",
            (source_id, it.url, canonical_url(it.url), it.title, it.summary,
             to_db(it.published), to_db(it.fetched_at)),
        )
        if cur.rowcount == 1:
            it.id = int(cur.lastrowid)
            new_ids.append(it.id)
    return new_ids


# ---------- keywords ----------

def sync_keywords(conn: sqlite3.Connection, keywords) -> bool:
    """Mirror the watchlist into the DB. Returns True if the list changed."""
    wanted = {k.lower(): k for k in keywords}
    existing = {r["term"].lower(): r["term"] for r in conn.execute("SELECT term FROM keywords")}
    if wanted.keys() == existing.keys():
        return False
    for lower in existing.keys() - wanted.keys():
        conn.execute("DELETE FROM keywords WHERE term = ?", (existing[lower],))
    for lower in wanted.keys() - existing.keys():
        conn.execute("INSERT INTO keywords (term) VALUES (?)", (wanted[lower],))
    return True


def tag_articles(conn: sqlite3.Connection, article_ids: list | None = None) -> int:
    """(Re)compute watchlist hits. article_ids=None retags every stored article."""
    kw_ids = {r["term"]: r["id"] for r in conn.execute("SELECT id, term FROM keywords")}
    compiled = compile_keywords(kw_ids)
    if article_ids is None:
        rows = conn.execute("SELECT id, title, summary FROM articles").fetchall()
    else:
        rows = [r for i in article_ids
                if (r := conn.execute("SELECT id, title, summary FROM articles WHERE id = ?",
                                      (int(i),)).fetchone()) is not None]
    hits = 0
    for row in rows:
        conn.execute("DELETE FROM article_keywords WHERE article_id = ?", (row["id"],))
        for term in match_keywords(f"{row['title']} {row['summary']}", compiled):
            conn.execute("INSERT INTO article_keywords (article_id, keyword_id) VALUES (?, ?)",
                         (row["id"], kw_ids[term]))
            hits += 1
    return hits


# ---------- enrichment: CVEs, actors, stories ----------

def enrich_pending(conn: sqlite3.Connection, matcher) -> int:
    """Extract CVEs and match actors for articles not yet processed by this ENRICH_VERSION."""
    rows = conn.execute(
        "SELECT id, title, summary FROM articles WHERE enriched_version < ?", (ENRICH_VERSION,)
    ).fetchall()
    for row in rows:
        text = f"{row['title']} {row['summary']}"
        conn.execute("DELETE FROM article_cves WHERE article_id = ?", (row["id"],))
        for cve_id in extract_cves(text):
            intel_store.ensure_cve(conn, cve_id)
            conn.execute("INSERT OR IGNORE INTO article_cves (article_id, cve_id) VALUES (?, ?)",
                         (row["id"], cve_id))
        _match_actors(conn, row["id"], text, matcher)
        conn.execute("UPDATE articles SET enriched_version = ? WHERE id = ?",
                     (ENRICH_VERSION, row["id"]))
    return len(rows)


def rematch_all_actors(conn: sqlite3.Connection, matcher) -> int:
    rows = conn.execute("SELECT id, title, summary FROM articles").fetchall()
    for row in rows:
        _match_actors(conn, row["id"], f"{row['title']} {row['summary']}", matcher)
    return len(rows)


def _match_actors(conn, article_id: int, text: str, matcher) -> None:
    conn.execute("DELETE FROM article_actors WHERE article_id = ?", (article_id,))
    if matcher is None:
        return
    for actor_id, alias in matcher.match(text).items():
        conn.execute("INSERT INTO article_actors (article_id, actor_id, matched_alias) VALUES (?, ?, ?)",
                     (article_id, actor_id, alias))


def cluster_stories(conn: sqlite3.Connection, window_hours: int, min_similarity: float,
                    min_shared_words: float, corpus_days: int = 90) -> int:
    """Assign a story to every article without one. Returns the number of articles clustered."""
    pending = conn.execute(
        "SELECT MIN(COALESCE(published_at, fetched_at)) FROM articles WHERE story_id IS NULL"
    ).fetchone()[0]
    if pending is None:
        return 0
    since = min(from_db(pending), datetime.now(timezone.utc) - timedelta(days=corpus_days))
    since = since - timedelta(hours=window_hours)
    rows = conn.execute(
        "SELECT id, source_id, title, COALESCE(published_at, fetched_at) AS t, story_id"
        "  FROM articles WHERE COALESCE(published_at, fetched_at) >= ?", (to_db(since),)
    ).fetchall()
    cves = {}
    for r in conn.execute("SELECT article_id, cve_id FROM article_cves"):
        cves.setdefault(r[0], set()).add(r[1])
    docs = [Doc(r["id"], r["source_id"], from_db(r["t"]), title_tokens(r["title"]),
                frozenset(cves.get(r["id"], ())), r["story_id"]) for r in rows]
    index = StoryIndex.build(docs)
    window = window_hours * 3600
    done = 0
    for doc in index.docs:  # oldest first, so stories grow in time order
        if doc.story_id is not None:
            continue
        story_id = best_match(index, doc, window, min_similarity, min_shared_words)
        when = to_db(doc.when)
        if story_id is None:
            cur = conn.execute("INSERT INTO stories (first_seen, last_seen, article_count)"
                               " VALUES (?, ?, 1)", (when, when))
            story_id = int(cur.lastrowid)
        else:
            conn.execute("UPDATE stories SET article_count = article_count + 1,"
                         " first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?)"
                         " WHERE id = ?", (when, when, story_id))
        conn.execute("UPDATE articles SET story_id = ? WHERE id = ?", (story_id, doc.id))
        doc.story_id = story_id
        done += 1
    return done


# ---------- maintenance ----------

def prune(conn: sqlite3.Connection, retention_days: int) -> int:
    """Delete articles and run logs older than the retention window. Returns articles deleted."""
    cutoff = to_db(datetime.now(timezone.utc) - timedelta(days=retention_days))
    cur = conn.execute("DELETE FROM articles WHERE COALESCE(published_at, fetched_at) < ?", (cutoff,))
    deleted = cur.rowcount
    conn.execute("DELETE FROM fetch_runs WHERE started_at < ?", (cutoff,))
    if deleted:
        conn.execute("DELETE FROM stories WHERE id NOT IN"
                     " (SELECT story_id FROM articles WHERE story_id IS NOT NULL)")
        conn.execute("UPDATE stories SET article_count ="
                     " (SELECT COUNT(*) FROM articles WHERE story_id = stories.id)")
    # CVEs no longer mentioned anywhere and not in KEV.
    conn.execute("DELETE FROM cves WHERE kev_date_added IS NULL AND first_seen < ?"
                 " AND cve_id NOT IN (SELECT cve_id FROM article_cves)", (cutoff,))
    return deleted


def backup(conn: sqlite3.Connection, backup_dir: Path, keep_daily: int = 7, keep_weekly: int = 4) -> Path:
    """Online backup (safe while running) to backups/cti-YYYYMMDD.db, then rotate."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    dest_path = backup_dir / f"cti-{today}.db"
    tmp_path = dest_path.with_suffix(".db.tmp")
    dest = sqlite3.connect(str(tmp_path))
    try:
        conn.backup(dest)
    finally:
        dest.close()
    tmp_path.replace(dest_path)
    _rotate_backups(backup_dir, keep_daily, keep_weekly)
    return dest_path


def _rotate_backups(backup_dir: Path, keep_daily: int, keep_weekly: int) -> None:
    files = sorted(backup_dir.glob("cti-[0-9]*.db"), reverse=True)  # newest first
    keep = set(files[:keep_daily])
    weeks = {}
    for f in files[keep_daily:]:
        try:
            day = datetime.strptime(f.stem[4:], "%Y%m%d")
        except ValueError:
            continue
        week = day.isocalendar()[:2]
        if week not in weeks and len(weeks) < keep_weekly:
            weeks[week] = f
    keep |= set(weeks.values())
    for f in files:
        if f not in keep:
            f.unlink()
