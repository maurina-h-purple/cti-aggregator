"""Phase 3 analytics: trending topics, KPIs, volume, actor activity, CVE/KEV detail, health."""

from datetime import datetime, timedelta, timezone

import pytest

from cti_aggregator.analytics import queries as q
from cti_aggregator.analytics import trends
from cti_aggregator.models import Item, to_db
from cti_aggregator.store import db, repo
from cti_aggregator.store import intel as intel_store

NOW = datetime.now(timezone.utc)


# ---------- term extraction ----------

def test_story_terms_skip_boilerplate_and_keep_topics():
    terms = trends.story_terms("Hackers Exploit Critical Siemens SIMATIC Flaw in Attacks on Energy Firms")
    assert "siemens" in terms and "simatic" in terms and "energy" in terms
    assert terms["siemens"] == "Siemens"  # surface form kept for display
    for generic in ("hacker", "exploit", "critical", "flaw", "attack", "firm"):
        assert generic not in terms
    assert "siemens simatic" in terms  # phrase of two topic words


def test_story_terms_plurals_urls_numbers_and_patch_tuesday():
    t = trends.story_terms("SANS ISC Stormcast https isc.sans.edu podcastdetail 9748 Patch Tuesday 2026")
    assert "patch tuesday" in t
    assert not any("isc.sans.edu" in k for k in t) and "9748" not in t and "2026" not in t
    assert "attack" not in trends.story_terms("Attacks surge")


def _sets(**terms):
    return {k: set(v) for k, v in terms.items()}


def test_trending_ranks_by_lift_once_baseline_is_ready():
    recent = _sets(nemesiis=range(10), microsoft=range(20, 32), ransom=range(40, 43))
    base = _sets(microsoft=range(100, 160), ransom=range(200, 230))
    rows = trends.trending(recent, base, n_recent=100, n_base=400, min_count=3)
    names = [r["term"] for r in rows]
    assert names[0] == "nemesiis"           # new and frequent
    assert "microsoft" not in names         # steady share (12% vs 15%): not trending
    assert "ransom" not in names            # below its usual share


def test_trending_falls_back_to_mentions_when_baseline_thin():
    recent = _sets(a=range(5), b=range(10, 18))
    rows = trends.trending(recent, {}, n_recent=50, n_base=10, min_count=3)
    assert not trends.baseline_ready(50, 10)
    assert [r["term"] for r in rows] == ["b", "a"]  # ranked by count


def test_trending_drops_word_covered_by_phrase():
    recent = _sets(**{"patch": range(6), "tuesday": range(6), "patch tuesday": range(6)})
    rows = trends.trending(recent, {}, 20, 0, min_count=3)
    assert [r["term"] for r in rows] == ["patch tuesday"]


# ---------- DB-backed queries ----------

@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "a.db")
    db.migrate(c)
    yield c
    c.close()


def _add(conn, source, title, hours_ago, category="News", summary=""):
    when = NOW - timedelta(hours=hours_ago)
    with db.transaction(conn):
        ids = repo.sync_sources(conn, [{"name": s, "url": f"https://{s.lower()}.example/f", "category": c}
                                       for s, c in (("Alpha", "News"), ("Beta", "Advisories"))])
        new = repo.insert_articles(conn, ids[source], [Item(
            title=title, url=f"https://{source.lower()}.example/{abs(hash((title, hours_ago)))}",
            source=source, category=category, published=when, fetched_at=when, summary=summary)])
        repo.enrich_pending(conn, None)
        repo.cluster_stories(conn, 72, 0.45, 1.5)
    return new[0]


def test_kpis_and_previous_period_completeness(conn):
    _add(conn, "Alpha", "Story one CVE-2026-1111", 2)
    _add(conn, "Beta", "Story two", 30)
    k = q.kpis(conn, 7)
    assert k["current"]["articles"] == 2 and k["current"]["cves"] == 1
    assert k["previous"]["articles"] == 0
    assert k["previous_complete"] is False        # history doesn't reach back 14 days
    _add(conn, "Alpha", "Very old story", 24 * 20)
    assert q.kpis(conn, 7)["previous_complete"] is True


def test_kpis_kev_count_matches_kev_list(conn):
    with db.transaction(conn):
        intel_store.upsert_kev(conn, [
            {"cve_id": f"CVE-2026-{1000 + i}", "date_added": (NOW.date() - timedelta(days=i)).isoformat(),
             "due_date": None, "vendor": "V", "product": "P", "name": "n", "description": "d", "ransomware": 0}
            for i in range(12)])
    for days in (7, 30):
        assert q.kpis(conn, days)["current"]["kev_added"] == len(q.new_kev_detail(conn, days))


def test_volume_daily_buckets_by_local_day_and_category(conn):
    _add(conn, "Alpha", "News item", 1)
    _add(conn, "Beta", "Advisory item", 1, category="Advisories")
    v = q.volume_daily(conn, 7)
    assert len(v["days"]) == 7 and v["days"][-1] == datetime.now().astimezone().date().isoformat()
    assert set(v["categories"]) == {"News", "Advisories"}
    assert sum(v["series"]["News"]) == 1 and sum(v["series"]["Advisories"]) == 1


def test_trending_terms_and_actor_activity_shapes(conn):
    for i, src in enumerate(("Alpha", "Beta", "Alpha")):
        _add(conn, src, f"Siemens SIMATIC advisory number {i}", i + 1)
    t = q.trending_terms(conn, 7)
    top = [x["term"].lower() for x in t["terms"]]
    assert top[0].startswith("siemens") and "advisory number" not in top
    assert len(t["terms"][0]["series"]) == 7 and t["terms"][0]["examples"]
    assert t["baseline_ready"] is False
    with db.transaction(conn):
        conn.execute("INSERT INTO actors (id, name, mitre_id, source) VALUES (1, 'Turla', 'G0010', 'mitre')")
        conn.execute("INSERT INTO article_actors (article_id, actor_id, matched_alias) "
                     "SELECT id, 1, 'Turla' FROM articles")
    a = q.actor_activity(conn, 7)
    assert a["actors"][0]["name"] == "Turla" and sum(a["actors"][0]["series"]) >= 1
    assert a["actors"][0]["latest"]["title"]


def test_critical_cves_detail_and_kev_in_news(conn):
    _add(conn, "Alpha", "Exploited flaw CVE-2026-1111 patched", 3)
    with db.transaction(conn):
        intel_store.upsert_kev(conn, [{"cve_id": "CVE-2026-1111", "date_added": NOW.date().isoformat(),
                                       "due_date": None, "vendor": "Acme", "product": "GW",
                                       "name": "Acme GW RCE", "description": "d", "ransomware": 1}])
    c = q.critical_cves_detail(conn, 7)[0]
    assert c["cve_id"] == "CVE-2026-1111" and c["summary"] == "Acme GW RCE"
    assert c["article_title"].startswith("Exploited flaw")
    assert q.new_kev_detail(conn, 7)[0]["in_news"] == 1


def test_watchlist_lists_every_term_and_source_health_rates(conn):
    with db.transaction(conn):
        repo.sync_keywords(conn, ["ransomware", "Okta"])
    _add(conn, "Alpha", "Ransomware hits hospital", 1)
    with db.transaction(conn):
        repo.tag_articles(conn, None)
        run = repo.start_run(conn)
        ids = dict(conn.execute("SELECT name, id FROM sources").fetchall())
        repo.record_source_result(conn, run, ids["Alpha"], True, None, 1, 1)
        repo.record_source_result(conn, run, ids["Beta"], False, "down", 0, 0)
    w = {t["term"]: t["stories"] for t in q.watchlist_daily(conn, 7)["terms"]}
    assert w == {"ransomware": 1, "Okta": 0}
    h = {s["name"]: s for s in q.source_health_detail(conn)}
    assert h["Alpha"]["success_rate"] == 1.0 and h["Beta"]["success_rate"] == 0.0
