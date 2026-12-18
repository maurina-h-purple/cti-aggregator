"""Shared test fixtures. Tests never touch the real data/, output/ or logs/ folders."""

import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cti_aggregator.config import load_config  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def rss(items, title="Test feed") -> bytes:
    """Build a small RSS document. items: (title, link, datetime|None, description)."""
    parts = [f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
             f"<title>{title}</title><link>https://example.com/</link><description>t</description>"]
    for t, link, when, desc in items:
        date = f"<pubDate>{format_datetime(when)}</pubDate>" if when else ""
        parts.append(f"<item><title>{t}</title><link>{link}</link>{date}"
                     f"<description>{desc}</description></item>")
    parts.append("</channel></rss>")
    return "".join(parts).encode("utf-8")


@pytest.fixture(autouse=True)
def no_network_or_real_secrets(monkeypatch):
    """Safety net for every test: intel downloads fail as 'offline' and the real
    credential store is never read. Tests that need intel data override get_json."""
    from cti_aggregator import credentials
    from cti_aggregator.fetch import actors, epss, kev, nvd
    from cti_aggregator.fetch.http import FetchError

    def offline(*args, **kwargs):
        raise FetchError("offline (test)")

    for mod in (actors, epss, kev, nvd):
        monkeypatch.setattr(mod, "get_json", offline)
    monkeypatch.setattr(credentials, "get_nvd_key", lambda: None)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delenv("NVD_API_KEY_FILE", raising=False)


@pytest.fixture
def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture
def make_config(tmp_path):
    """Write a sources.yaml into tmp_path with all folders inside tmp_path."""
    def _make(sources=None, keywords=("ransomware", "CVE-2026"), **settings):
        doc = {
            "settings": {
                "days_back": 14, "retention_days": 365,
                "data_dir": str(tmp_path / "data"),
                "output_dir": str(tmp_path / "output"),
                "log_dir": str(tmp_path / "logs"),
                **settings,
            },
            "keywords": list(keywords),
            "sources": sources if sources is not None else [
                {"name": "Alpha", "url": "https://alpha.example/feed", "category": "News"},
                {"name": "Beta", "url": "https://beta.example/feed", "category": "Advisories"},
                {"name": "Broken", "url": "https://broken.example/feed", "category": "News"},
            ],
        }
        path = tmp_path / "sources.yaml"
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        return load_config(path)
    return _make
