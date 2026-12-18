"""Untrusted-input handling: HTML stripping and URL cleaning.

Feed content is hostile input. All HTML is reduced to plain text here; the
browser only ever renders it via textContent.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_SCHEMES = ("http://", "https://")
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref",
}


class _TextExtractor(HTMLParser):
    """Strip all tags from untrusted HTML, keeping text content only."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._chunks = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip_depth += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data):
        if not self._skip_depth:
            self._chunks.append(data)

    def text(self):
        return re.sub(r"\s+", " ", " ".join(self._chunks)).strip()


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    parser = _TextExtractor()
    try:
        parser.feed(raw)
        parser.close()
    except Exception:
        # Fall back to escaping everything if the parser chokes.
        return html.escape(raw)
    return parser.text()


def is_http_url(url: str) -> bool:
    return url.lower().startswith(ALLOWED_SCHEMES)


def _strip_tracking(query: str) -> str:
    return urlencode([(k, v) for k, v in parse_qsl(query) if k.lower() not in TRACKING_PARAMS])


def canonical_url(url: str) -> str:
    """Normalize a URL for duplicate detection: lowercase scheme/host, no fragment or trackers."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path,
                       _strip_tracking(parts.query), ""))


def clean_url(url: str) -> str:
    """Strip tracking params from a link before storing/serving it."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       _strip_tracking(parts.query), parts.fragment))


def one_line(text: str, limit: int = 300) -> str:
    """Collapse control characters so external text can't forge log lines."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))[:limit]
