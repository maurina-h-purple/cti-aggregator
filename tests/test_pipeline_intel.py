"""End-to-end Phase 2: runs with fake KEV / EPSS / NVD / MISP services."""

import json
import shutil
from collections import Counter
from datetime import timedelta

import pytest
import requests

from conftest import FIXTURES, ROOT, rss
from cti_aggregator import cli, credentials
from cti_aggregator.fetch import actors, epss, feeds, http, kev, nvd
from cti_aggregator.store import db

INTEL = FIXTURES / "intel"
KEY = "12345678-1234-1234-1234-123456789abc"


class _Resp:
    def __init__(self, body):
        self.body = body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def raise_for_status(self):
        pass
    def iter_content(self, chunk_size):
        yield self.body


@pytest.fixture
def world(monkeypatch, now, make_config, tmp_path):
    """Fake news feeds + fake intel services. Returns a namespace with call log and config."""
    pages = {
        "https://alpha.example/feed": rss([
            ("Fancy Bear exploits Acme Gateway flaw CVE-2026-1111", "https://alpha.example/a1",
             now - timedelta(hours=5), "Russian APT targets routers."),
            ("Unrelated product launch", "https://alpha.example/a2", now - timedelta(hours=1), ""),
        ]),
        "https://beta.example/feed": rss([
            ("Acme patches exploited gateway bug (CVE-2026-1111)", "https://beta.example/b1",
             now - timedelta(hours=3), "Attackers are exploiting it."),
        ]),
    }
    monkeypatch.setattr(feeds.requests, "get", lambda url, **kw: _Resp(pages[url]) if url in pages
                        else (_ for _ in ()).throw(requests.ConnectionError("down")))
    monkeypatch.setattr(feeds, "use_os_trust_store", lambda: None)

    calls, headers_seen = Counter(), []
    files = {"known_exploited": "kev.json", "threat-actor.json": "misp_threat_actor.json",
             "mitre-intrusion-set.json": "misp_intrusion_set.json"}
    state = {"intel_down": False}

    def fake_get_json(url, *, timeout, max_bytes, params=None, headers=None, etag=None,
                      last_modified=None):
        name = next((k for k in ("known_exploited", "threat-actor", "mitre-intrusion", "epss", "nvd")
                     if k in url), url)
        calls[name] += 1
        if state["intel_down"]:
            raise http.FetchError("HTTP 503", 503)
        headers_seen.append(dict(headers or {}))
        for key, f in files.items():
            if key in url:
                return http.JsonResponse(json.loads((INTEL / f).read_text(encoding="utf-8")),
                                         False, '"v1"', None, "hash")
        if "epss" in url:
            return http.JsonResponse({"data": [{"cve": c, "epss": "0.91", "percentile": "0.99",
                                                "date": "2026-12-18"} for c in params["cve"].split(",")]},
                                     False, None, None, None)
        if "nvd" in url:
            if params["cveId"] == "CVE-2026-1111":
                return http.JsonResponse(json.loads((INTEL / "nvd_cve.json").read_text(encoding="utf-8")),
                                         False, None, None, None)
            raise http.FetchError("HTTP 404", 404)
        raise AssertionError(url)

    for mod in (actors, epss, kev, nvd):
        monkeypatch.setattr(mod, "get_json", fake_get_json)
    sleeps = []
    monkeypatch.setattr(nvd.time, "sleep", sleeps.append)

    overrides = tmp_path / "actor_overrides.yaml"
    shutil.copy(ROOT / "actor_overrides.yaml", overrides)
    cfg = make_config(sources=[
        {"name": "Alpha", "url": "https://alpha.example/feed", "category": "News"},
        {"name": "Beta", "url": "https://beta.example/feed", "category": "News"},
    ])
    cfg = cfg.__class__(cfg.settings, cfg.keywords, cfg.sources,
                        cfg.intel.__class__(**{**cfg.intel.__dict__, "overrides_path": overrides}))

    class W:
        pass
    w = W()
    w.cfg, w.calls, w.headers, w.state, w.sleeps, w.overrides = cfg, calls, headers_seen, state, sleeps, overrides
    w.page = lambda: json.loads((cfg.settings.output_dir / "api" / "v1" / "stories" / "latest.json").read_text(encoding="utf-8"))
    w.meta = lambda: json.loads((cfg.settings.output_dir / "api" / "v1" / "meta.json").read_text(encoding="utf-8"))
    w.db = lambda: db.connect(cfg.settings.db_path)
    return w


def test_full_run_enriches_and_groups(world):
    assert cli.cmd_run(world.cfg) == 0
    items = world.page()["items"]
    story = next(i for i in items if "CVE-2026-1111" in [c["id"] for c in i["cves"]])
    assert len(story["dupes"]) == 1  # Alpha + Beta grouped by the shared CVE
    cve = story["cves"][0]
    assert cve == {"id": "CVE-2026-1111", "cvss": 9.8, "severity": "CRITICAL", "epss": 0.91,
                   "kev": True, "ransomware": True}
    assert story["actors"] == ["APT28"]
    assert len(items) == 2
    conn = world.db()
    stats = dict(conn.execute("SELECT name, items FROM intel_sources").fetchall())
    assert stats["kev"] == 3 and stats["actors"] >= 8
    conn.close()
    assert "NVD API but is not endorsed" in world.meta()["attribution"]


def test_refresh_intervals_respected(world):
    cli.cmd_run(world.cfg)
    first = Counter(world.calls)
    cli.cmd_run(world.cfg)
    second = world.calls - first
    assert second["known_exploited"] == 0 and second["threat-actor"] == 0  # not due yet
    assert second["epss"] == 0                                             # refreshed < 24h ago
    assert second["nvd"] == 0                                              # scored, < 30 days


def test_nvd_key_sent_in_header_never_logged_or_stored(world, monkeypatch, caplog):
    monkeypatch.setattr(credentials, "get_nvd_key", lambda: KEY)
    caplog.set_level("DEBUG")
    cli.cmd_run(world.cfg)
    nvd_headers = [h for h in world.headers if "apiKey" in h]
    assert nvd_headers and all(h["apiKey"] == KEY for h in nvd_headers)
    assert "API key" in caplog.text and KEY not in caplog.text
    assert KEY.encode() not in world.cfg.settings.db_path.read_bytes()


def test_nvd_rate_limit_spacing_without_key(world):
    cli.cmd_run(world.cfg)
    assert world.sleeps == [] or all(s == nvd.INTERVAL_NO_KEY for s in world.sleeps)


def test_intel_outage_does_not_break_the_news_run(world):
    world.state["intel_down"] = True
    assert cli.cmd_run(world.cfg) == 0
    items = world.page()["items"]
    assert len(items) == 2  # still grouped by the shared CVE ID extracted from the text
    assert all(c["cvss"] is None for i in items for c in i["cves"])
    conn = world.db()
    errors = dict(conn.execute("SELECT name, last_error FROM intel_sources").fetchall())
    assert "503" in errors["kev"]
    conn.close()


def test_overrides_change_rebuilds_actor_catalog(world):
    cli.cmd_run(world.cfg)
    world.overrides.write_text(world.overrides.read_text(encoding="utf-8") +
                               "\n# local tweak\n", encoding="utf-8")
    world.overrides.write_text(world.overrides.read_text(encoding="utf-8").replace(
        "ignored_aliases:\n", "ignored_aliases:\n  - Fancy Bear\n"), encoding="utf-8")
    before = Counter(world.calls)
    cli.cmd_run(world.cfg)
    assert (world.calls - before)["threat-actor"] == 1  # rebuilt immediately, not after a week
    story = next(i for i in world.page()["items"] if i["cves"])
    assert story["actors"] == []  # the only alias that matched is now ignored


def test_reprocess_and_prune(world):
    cli.cmd_run(world.cfg)
    assert cli.cmd_reprocess(world.cfg) == 0
    conn = world.db()
    assert conn.execute("SELECT COUNT(*) FROM stories").fetchone()[0] == 2
    with db.transaction(conn):
        conn.execute("UPDATE articles SET published_at = '2020-01-01T00:00:00Z', fetched_at = '2020-01-01T00:00:00Z'")
        conn.execute("UPDATE cves SET first_seen = '2020-01-01T00:00:00Z'")
    from cti_aggregator.store import repo
    with db.transaction(conn):
        repo.prune(conn, 365)
    assert conn.execute("SELECT COUNT(*) FROM stories").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM article_cves").fetchone()[0] == 0
    kept = {r[0] for r in conn.execute("SELECT cve_id FROM cves")}
    assert "CVE-2026-1111" in kept  # still in KEV, so kept
    conn.close()


def test_upgrade_from_phase1_database_backfills_history(world, tmp_path):
    """A database created by Phase 1 (schema v1, articles already stored) gets enriched."""
    only_v1 = tmp_path / "migs"
    only_v1.mkdir()
    shutil.copy(db.MIGRATIONS_DIR / "001_initial.sql", only_v1)
    conn = db.connect(world.cfg.settings.db_path)
    db.migrate(conn, only_v1)
    from cti_aggregator.store import repo
    from cti_aggregator.models import Item
    from datetime import datetime, timezone
    when = datetime.now(timezone.utc) - timedelta(days=2)
    with db.transaction(conn):
        ids = repo.sync_sources(conn, world.cfg.sources)
        repo.insert_articles(conn, ids["Alpha"], [Item(
            title="Old story about CVE-2017-10271 exploitation", url="https://alpha.example/old",
            source="Alpha", category="News", published=when, fetched_at=when, summary="")])
    conn.close()
    assert cli.cmd_run(world.cfg) == 0
    conn = world.db()
    assert db.schema_version(conn) == 2
    assert conn.execute("SELECT COUNT(*) FROM articles WHERE enriched_version = 0").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM articles WHERE story_id IS NULL").fetchone()[0] == 0
    row = conn.execute("SELECT kev_date_added FROM cves WHERE cve_id = 'CVE-2017-10271'").fetchone()
    assert row[0] == "2022-01-10"
    conn.close()
