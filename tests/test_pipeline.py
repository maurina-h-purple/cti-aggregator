"""End-to-end: run the CLI against fake feeds and check the database and output."""

import json
import re
from datetime import timedelta

import pytest
import requests

from conftest import ROOT, rss
from cti_aggregator import cli
from cti_aggregator.fetch import feeds
from cti_aggregator.store import db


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
def fake_web(monkeypatch, now):
    """Serve canned feeds by URL; anything else is a connection error."""
    pages = {
        "https://alpha.example/feed": rss([
            ("Ransomware gang hits hospital", "https://alpha.example/a1?utm_source=rss",
             now - timedelta(hours=2), "Details about CVE-2026-1111"),
            ("Patch Tuesday roundup", "https://alpha.example/a2", now - timedelta(days=1), ""),
            ("Ancient story", "https://alpha.example/old", now - timedelta(days=60), ""),
        ]),
        "https://beta.example/feed": rss([
            ("Advisory &lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt; issued",
             "https://beta.example/b1", now - timedelta(hours=1), ""),
            ("Undated advisory", "https://beta.example/b2", None, ""),
        ]),
    }

    def fake_get(url, **kwargs):
        assert kwargs.get("verify", True) is True
        if url not in pages:
            raise requests.ConnectionError("simulated outage\r\nFAKE LOG LINE")
        return _Resp(pages[url])

    monkeypatch.setattr(feeds.requests, "get", fake_get)
    monkeypatch.setattr(feeds, "use_os_trust_store", lambda: None)
    return pages


def _db(cfg):
    return db.connect(cfg.settings.db_path)


def test_run_stores_history_without_duplicates(make_config, fake_web):
    cfg = make_config()
    assert cli.cmd_run(cfg) == 0
    conn = _db(cfg)
    assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 4  # old one excluded
    run = conn.execute("SELECT status, articles_new FROM fetch_runs").fetchone()
    assert tuple(run) == ("partial", 4)
    broken = conn.execute(
        "SELECT ok, error FROM fetch_run_sources frs JOIN sources s ON s.id = frs.source_id"
        " WHERE s.name = 'Broken'").fetchone()
    assert broken[0] == 0 and "\n" not in broken[1] and "\r" not in broken[1]
    conn.close()

    assert cli.cmd_run(cfg) == 0  # second run: same feeds, nothing new
    conn = _db(cfg)
    assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 4
    assert conn.execute("SELECT COUNT(*) FROM fetch_runs").fetchone()[0] == 2
    assert conn.execute("SELECT articles_new FROM fetch_runs ORDER BY id DESC").fetchone()[0] == 0
    conn.close()


def test_output_page_is_safe_and_complete(make_config, fake_web):
    cfg = make_config()
    cli.cmd_run(cfg)
    out = cfg.settings.output_dir
    data = json.loads((out / "api" / "v1" / "stories" / "latest.json").read_text(encoding="utf-8"))
    # Pages are copied verbatim: no data is ever spliced into HTML.
    for page in ("index.html", "dashboard.html"):
        assert (out / page).read_bytes() == (ROOT / "web" / page).read_bytes()
    assert not (out / "data.json").exists()
    titles = [i["title"] for i in data["items"]]
    assert titles[-1] == "Undated advisory"  # undated last
    assert all("<" not in t for t in titles)
    hits = {i["title"]: i["alerts"] for i in data["items"]}
    assert hits["Ransomware gang hits hospital"] == ["CVE-2026", "ransomware"]
    health = json.loads((out / "api" / "v1" / "sources" / "health.json").read_text(encoding="utf-8"))
    status = {s["name"]: s for s in health["sources"]}
    assert status["Broken"]["ok"] == 0 and status["Alpha"]["items_seen"] == 2
    assert "\r" not in status["Broken"]["error"] and "\n" not in status["Broken"]["error"]
    assert not list(cfg.settings.output_dir.glob("*.tmp"))


def test_watchlist_change_retags_history(make_config, fake_web):
    cli.cmd_run(make_config(keywords=["ransomware"]))
    cfg = make_config(keywords=["Patch Tuesday"])
    cli.cmd_run(cfg)
    data = json.loads((cfg.settings.output_dir / "api" / "v1" / "stories" / "latest.json").read_text(encoding="utf-8"))
    flagged = {i["title"] for i in data["items"] if i["alerts"]}
    assert flagged == {"Patch Tuesday roundup"}


def test_rebuild_and_stats_work_offline(make_config, fake_web, monkeypatch, capsys):
    cfg = make_config()
    cli.cmd_run(cfg)
    monkeypatch.setattr(feeds.requests, "get", lambda *a, **k: pytest.fail("network used"))
    (cfg.settings.output_dir / "index.html").unlink()
    assert cli.cmd_rebuild(cfg) == 0
    assert (cfg.settings.output_dir / "index.html").exists()
    assert cli.cmd_stats(cfg) == 0
    assert json.loads(capsys.readouterr().out)["articles"] == 4


def test_all_sources_failing_returns_error(make_config, monkeypatch):
    monkeypatch.setattr(feeds, "use_os_trust_store", lambda: None)
    def down(url, **kwargs):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(feeds.requests, "get", down)
    cfg = make_config()
    assert cli.cmd_run(cfg) == 1
    conn = _db(cfg)
    assert conn.execute("SELECT status FROM fetch_runs").fetchone()[0] == "failed"
    conn.close()


def test_main_entry_point_uses_config_flag(make_config, fake_web):
    cfg = make_config()
    assert cli.main(["run", "--config", str(cfg.settings.data_dir.parent / "sources.yaml")]) == 0
    assert (cfg.settings.log_dir / "cti.log").exists()
