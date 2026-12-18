"""Fetch and parse RSS/Atom feeds.

- TLS verification always on (roots from the OS store via truststore, see
  use_os_trust_store); per-feed timeout; hard response-size cap.
- Only http/https entry links are kept; all text is reduced to plain text.
"""

from __future__ import annotations

import calendar
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import feedparser
import requests

from .. import __version__
from ..config import Settings
from ..enrich.dedupe import title_tokens
from ..enrich.sanitize import clean_url, is_http_url, one_line, strip_html
from ..models import Item

USER_AGENT = f"cti-aggregator/{__version__} (+self-hosted RSS reader)"
log = logging.getLogger(__name__)


@dataclass
class FetchResult:
    source: dict
    payload: bytes | None
    error: str | None


def use_os_trust_store() -> None:
    """Verify TLS against the OS certificate store (Windows/macOS/Linux).

    Needed on networks that do TLS inspection with an internally-issued root CA.
    Verification stays ON either way; this only changes which roots are trusted.
    """
    try:
        import truststore
    except ImportError:
        log.warning("truststore not installed; using bundled certifi roots")
        return
    truststore.inject_into_ssl()


def fetch_feed(source: dict, settings: Settings) -> FetchResult:
    """Fetch one feed with timeout + size cap."""
    try:
        with requests.get(
            source["url"],
            headers={"User-Agent": USER_AGENT},
            timeout=settings.request_timeout,
            stream=True,
        ) as resp:
            resp.raise_for_status()
            limit = settings.max_response_bytes
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=65536):
                buf.extend(chunk)
                if len(buf) > limit:
                    return FetchResult(source, None, f"response exceeded {limit} bytes")
            return FetchResult(source, bytes(buf), None)
    except requests.RequestException as exc:
        return FetchResult(source, None, one_line(exc))


def entry_published(entry) -> datetime | None:
    """Return the entry's publish time as an aware UTC datetime, or None.

    feedparser normalizes dates to UTC struct_time, so convert with
    calendar.timegm (UTC). time.mktime would treat it as local time and shift
    every timestamp by the machine's UTC offset.
    """
    ts = entry.get("published_parsed") or entry.get("updated_parsed")
    if not ts:
        return None
    try:
        published = datetime.fromtimestamp(calendar.timegm(ts), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    # Bogus future dates (bad feeds) would otherwise pin themselves to the top.
    if published > datetime.now(timezone.utc) + timedelta(days=1):
        return None
    return published


def parse_entries(source: dict, payload: bytes, settings: Settings, cutoff: datetime) -> list:
    parsed = feedparser.parse(payload)
    fetched_at = datetime.now(timezone.utc)
    items = []
    for entry in parsed.entries[: settings.max_items_per_source]:
        link = str(entry.get("link", "")).strip()
        if not is_http_url(link):
            continue
        title = strip_html(str(entry.get("title", ""))).strip()
        if not title:
            continue
        published = entry_published(entry)
        # Undated entries are kept (published=None) rather than stamped "now".
        if published is not None and published < cutoff:
            continue
        items.append(
            Item(
                title=title[:300],
                url=clean_url(link)[:2000],
                source=source["name"],
                category=source["category"],
                published=published,
                fetched_at=fetched_at,
                summary=strip_html(str(entry.get("summary", "")))[:400],
                _tokens=title_tokens(title),
            )
        )
    return items
