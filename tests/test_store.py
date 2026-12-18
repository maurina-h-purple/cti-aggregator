"""Database schema, migrations, writes, pruning and backups."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from cti_aggregator.analytics import queries
from cti_aggregator.models import Item, to_db
from cti_aggregator.store import db, repo


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    db.migrate(c)
    yield c
    c.close()


def _item(url, title="Some story", days_ago=0, published=True, summary=""):
    when = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return Item(title=title, url=url, source="Alpha", category="News",
                published=when if published else None, fetched_at=when, summary=summary)


def _sources(conn, names=("Alpha", "Beta")):
    with db.transaction(conn):
        return repo.sync_sources(conn, [{"name": n, "url": f"https://{n.lower()}.example/feed",
                                         "category": "News"} for n in names])


def test_migrations_apply_once_and_set_pragmas(conn, tmp_path):
    assert db.schema_version(conn) == 2
    assert db.migrate(conn) == 2  # idempotent
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"sources", "fetch_runs", "fetch_run_sources", "articles", "keywords",
            "article_keywords", "schema_version", "stories", "cves", "article_cves",
            "actors", "actor_aliases", "article_actors", "intel_sources"} <= tables
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_failed_migration_rolls_back(tmp_path):
    mig = tmp_path / "migs"
    mig.mkdir()
    (mig / "001_ok.sql").write_text("CREATE TABLE a (x INTEGER);")
    (mig / "002_bad.sql").write_text("CREATE TABLE b (x INTEGER); THIS IS NOT SQL;")
    c = db.connect(tmp_path / "m.db")
    with pytest.raises(sqlite3.Error):
        db.migrate(c, mig)
    assert db.schema_version(c) == 1
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "a" in tables and "b" not in tables
    c.close()


def test_transaction_rolls_back_on_error(conn):
    ids = _sources(conn)
    with pytest.raises(RuntimeError):
        with db.transaction(conn):
            repo.insert_articles(conn, ids["Alpha"], [_item("https://a.example/1")])
            raise RuntimeError("boom")
    assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 0


def test_insert_ignores_known_urls_including_tracking_variants(conn):
    ids = _sources(conn)
    with db.transaction(conn):
        first = repo.insert_articles(conn, ids["Alpha"], [_item("https://a.example/1")])
        again = repo.insert_articles(conn, ids["Beta"], [
            _item("https://a.example/1?utm_source=x"),
            _item("https://A.EXAMPLE/1#comments"),
            _item("https://a.example/2"),
        ])
    assert len(first) == 1 and len(again) == 1
    assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 2


def test_sources_removed_from_config_are_disabled_not_deleted(conn):
    ids = _sources(conn, ("Alpha", "Beta"))
    with db.transaction(conn):
        repo.insert_articles(conn, ids["Beta"], [_item("https://b.example/1")])
    ids2 = _sources(conn, ("Alpha",))
    assert set(ids2) == {"Alpha"}
    row = conn.execute("SELECT enabled FROM sources WHERE name = 'Beta'").fetchone()
    assert row[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1


def test_keyword_tagging_and_watchlist_change(conn):
    ids = _sources(conn)
    with db.transaction(conn):
        assert repo.sync_keywords(conn, ["ransomware"]) is True
        assert repo.sync_keywords(conn, ["Ransomware"]) is False  # case-insensitive
        new = repo.insert_articles(conn, ids["Alpha"], [
            _item("https://a.example/1", "Ransomware hits hospital"),
            _item("https://a.example/2", "Okta outage"),
        ])
        repo.tag_articles(conn, new)
    assert queries.watchlist_hits(conn) == [{"term": "ransomware", "hits": 1}]
    with db.transaction(conn):
        assert repo.sync_keywords(conn, ["Okta"]) is True
        repo.tag_articles(conn, None)
    assert queries.watchlist_hits(conn) == [{"term": "Okta", "hits": 1}]


def test_prune_removes_only_old_rows(conn):
    ids = _sources(conn)
    with db.transaction(conn):
        repo.insert_articles(conn, ids["Alpha"], [
            _item("https://a.example/new", days_ago=10),
            _item("https://a.example/old", days_ago=400),
            _item("https://a.example/undated-old", days_ago=400, published=False),
        ])
        conn.execute("INSERT INTO fetch_runs (started_at) VALUES (?)",
                     (to_db(datetime.now(timezone.utc) - timedelta(days=400)),))
        assert repo.prune(conn, 365) == 2
    assert conn.execute("SELECT url FROM articles").fetchall()[0][0] == "https://a.example/new"
    assert conn.execute("SELECT COUNT(*) FROM fetch_runs").fetchone()[0] == 0


def test_latest_articles_window_order_and_keywords(conn):
    ids = _sources(conn)
    with db.transaction(conn):
        repo.sync_keywords(conn, ["ransomware", "zero-day"])
        new = repo.insert_articles(conn, ids["Alpha"], [
            _item("https://a.example/1", "Older ransomware story", days_ago=3),
            _item("https://a.example/2", "Newer zero-day ransomware story", days_ago=1),
            _item("https://a.example/3", "Undated story", published=False),
            _item("https://a.example/4", "Too old", days_ago=30),
        ])
        repo.tag_articles(conn, new)
    rows = queries.latest_articles(conn, days=14)
    assert [r["url"] for r in rows] == ["https://a.example/2", "https://a.example/1",
                                        "https://a.example/3"]
    assert rows[0]["keywords"] == ["ransomware", "zero-day"]


def test_backup_is_a_valid_copy_and_rotates(conn, tmp_path):
    ids = _sources(conn)
    with db.transaction(conn):
        repo.insert_articles(conn, ids["Alpha"], [_item("https://a.example/1")])
    bdir = tmp_path / "backups"
    bdir.mkdir()
    start = datetime(2026, 1, 1)
    for i in range(40):  # pre-existing daily backups for 40 days
        (bdir / f"cti-{(start + timedelta(days=i)):%Y%m%d}.db").write_bytes(b"old")
    path = repo.backup(conn, bdir)
    copy = sqlite3.connect(str(path))
    assert copy.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1
    copy.close()
    assert len(list(bdir.glob("cti-*.db"))) == 7 + 4
    assert not list(bdir.glob("*.tmp"))


def test_readonly_connection_cannot_write(conn, tmp_path):
    ro = db.connect(tmp_path / "test.db", readonly=True)
    with pytest.raises(sqlite3.OperationalError):
        ro.execute("DELETE FROM articles")
    ro.close()
