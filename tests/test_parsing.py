"""Feed parsing, sanitizing, dates, fetching limits, keywords, config validation."""

import os
import time
from datetime import datetime, timezone

import pytest
import yaml

from conftest import FIXTURES, ROOT
from cti_aggregator.config import Settings, load_config
from cti_aggregator.enrich import dedupe as dd
from cti_aggregator.enrich.keywords import tag_keywords
from cti_aggregator.enrich.sanitize import one_line, strip_html
from cti_aggregator.fetch import feeds
from cti_aggregator.models import Item, sort_key

SETTINGS = Settings(days_back=14, max_items_per_source=40, request_timeout=5,
                    max_response_bytes=1024, dedupe_similarity=0.75, retention_days=365,
                    data_dir=ROOT, output_dir=ROOT, log_dir=ROOT)
SOURCE = {"name": "Hostile", "url": "https://example.com/feed", "category": "News"}
CUTOFF = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def denver_tz():
    """Run with a non-UTC local timezone to catch local-time conversion bugs."""
    if not hasattr(time, "tzset"):
        # Windows: can't switch zones in-process; the machine's own local zone
        # (non-UTC on the target laptop) still exercises the bug.
        yield
        return
    old = os.environ.get("TZ")
    os.environ["TZ"] = "America/Denver"
    time.tzset()
    yield
    if old is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = old
    time.tzset()


@pytest.fixture
def items():
    payload = (FIXTURES / "hostile_feed.xml").read_bytes()
    return {i.url: i for i in feeds.parse_entries(SOURCE, payload, SETTINGS, CUTOFF)}


# ---------- sanitizing ----------

def test_strip_html_removes_tags_and_script_bodies():
    out = strip_html('<p>Hi <b>there</b><script>evil()</script><style>x{}</style></p>')
    assert out == "Hi there"


def test_titles_and_summaries_are_plain_text(items):
    first = items["https://example.com/a?id=1"]
    assert first.title == "Real headline about CVE-2026-1234"
    assert first.summary == "Summary text ends here."


def test_non_http_links_are_dropped(items):
    # 9 fixture items - javascript: - data: - empty title - too old = 5
    assert set(items) == {
        "https://example.com/a?id=1", "https://example.com/undated",
        "https://example.com/offset", "https://example.com/breakout",
        "https://example.com/future",
    }


def test_breakout_markup_stripped_from_titles(items):
    title = items["https://example.com/breakout"].title
    assert "<" not in title and "alert" not in title


def test_one_line_blocks_log_forging():
    assert one_line("bad\r\nINFO forged line\x1b[31m") == "bad INFO forged line [31m"


# ---------- dates ----------

def test_gmt_timestamp_is_utc_regardless_of_local_tz(denver_tz):
    payload = (FIXTURES / "hostile_feed.xml").read_bytes()
    got = {i.url: i for i in feeds.parse_entries(SOURCE, payload, SETTINGS, CUTOFF)}
    expected = datetime(2026, 6, 10, 18, 0, tzinfo=timezone.utc)
    assert got["https://example.com/a?id=1"].published == expected
    assert got["https://example.com/offset"].published == expected  # 12:00 at -06:00


def test_undated_and_future_entries_have_no_fake_date(items):
    assert items["https://example.com/undated"].published is None
    assert items["https://example.com/future"].published is None
    assert items["https://example.com/undated"].fetched_at is not None


def test_undated_sort_after_dated(items):
    flags = [i.published is not None for i in sorted(items.values(), key=sort_key, reverse=True)]
    assert flags == sorted(flags, reverse=True)


# ---------- robustness ----------

@pytest.mark.parametrize("payload", [
    b"", b"not xml at all", b"\x00\xff\xfe garbage",
    b"<rss><channel><item><title>Truncated</title><link>https://e.com/x</link>",
])
def test_malformed_feeds_do_not_crash(payload):
    assert isinstance(feeds.parse_entries(SOURCE, payload, SETTINGS, CUTOFF), list)


class _FakeResp:
    def __init__(self, chunks):
        self._chunks = chunks
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def raise_for_status(self):
        pass
    def iter_content(self, chunk_size):
        yield from self._chunks


def test_fetch_enforces_size_cap_and_keeps_tls_verification(monkeypatch):
    seen = {}
    def fake_get(url, **kwargs):
        seen.update(kwargs)
        return _FakeResp([b"x" * 600, b"x" * 600])
    monkeypatch.setattr(feeds.requests, "get", fake_get)
    result = feeds.fetch_feed(SOURCE, SETTINGS)
    assert result.payload is None and "exceeded" in result.error
    assert seen.get("verify", True) is True
    assert seen["timeout"] == SETTINGS.request_timeout


# ---------- keywords & display dedupe ----------

def _item(title, url="https://e.com/x", source="S"):
    now = datetime.now(timezone.utc)
    return Item(title=title, url=url, source=source, category="News", published=now,
                fetched_at=now, summary="", _tokens=dd.title_tokens(title))


def test_keyword_matching_boundaries():
    its = [_item("Patch CVE-2026-1234 now"), _item("XCVE-2026 is not a match"),
           _item("Oktapus campaign"), _item("Okta breach")]
    tag_keywords(its, ["CVE-2026", "Okta"])
    assert [i.alerts for i in its] == [["CVE-2026"], [], [], ["Okta"]]


def test_dedupe_merges_same_canonical_url():
    out = dd.dedupe([_item("Story", url="https://e.com/s?utm_source=x", source="A"),
                     _item("Story", url="https://E.com/s#frag", source="B")], 0.75)
    assert len(out) == 1 and len(out[0].dupes) == 1


# ---------- config ----------

def test_config_rejects_non_http_and_duplicate_sources(tmp_path):
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(yaml.safe_dump({"sources": [
        {"name": "ok", "url": "https://e.com/feed"},
        {"name": "OK", "url": "https://e.com/dupe"},
        {"name": "bad", "url": "javascript:alert(1)"},
        {"name": "file", "url": "file:///etc/passwd"},
        "not-a-mapping",
    ]}), encoding="utf-8")
    assert [s["name"] for s in load_config(cfg).sources] == ["ok"]


def test_config_refuses_yaml_object_tags(tmp_path):
    cfg = tmp_path / "sources.yaml"
    cfg.write_text('sources: !!python/object/apply:os.system ["echo pwned"]\n', encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_config(cfg)


@pytest.mark.parametrize("key,value", [("max_response_bytes", 10**10), ("request_timeout", 0),
                                       ("retention_days", 1), ("dedupe_similarity", 2)])
def test_config_rejects_out_of_range_settings(tmp_path, key, value):
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(yaml.safe_dump({"settings": {key: value},
                                   "sources": [{"name": "a", "url": "https://e.com"}]}),
                   encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(cfg)


def test_real_sources_yaml_loads():
    cfg = load_config(ROOT / "sources.yaml")
    assert len(cfg.sources) >= 15
    assert all(s["url"].startswith("https://") for s in cfg.sources)
    assert cfg.settings.retention_days == 365
