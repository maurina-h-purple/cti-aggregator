#!/usr/bin/env python3
"""
OSINT Aggregator — secure cybersecurity news feed aggregator. (v1.0)

Fetches RSS/Atom feeds defined in sources.yaml, deduplicates cross-source
coverage, flags watchlist keywords, and renders a static HTML page.

Security design:
- Feed content is untrusted input. All HTML is stripped server-side; the
  template renders text via textContent only (no innerHTML of feed data).
- Only http/https URLs are accepted, from config and from feed entries.
- Per-feed timeout and response size cap; TLS verification always on.
- YAML loaded with safe_load; no dynamic code execution anywhere.
- Output JSON embeds with '<' escaped to prevent </script> breakout.
"""

import concurrent.futures
import html
import json
import logging
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import feedparser
import requests
import yaml

BASE_DIR = Path(__file__).resolve().parent
USER_AGENT = "osint-aggregator/1.0 (+self-hosted RSS reader)"
ALLOWED_SCHEMES = ("http://", "https://")
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref",
}
STOPWORDS = {
    "a", "an", "the", "to", "of", "in", "on", "for", "and", "or", "with",
    "is", "are", "as", "at", "by", "its", "it", "from", "after", "new",
}

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger("aggregator")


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


def canonical_url(url: str) -> str:
    """Normalize URL for dedupe: drop fragments and tracking params."""
    parts = urlsplit(url)
    query = urlencode(
        [(k, v) for k, v in parse_qsl(parts.query) if k.lower() not in TRACKING_PARAMS]
    )
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, query, ""))


def clean_url(url: str) -> str:
    """Strip tracking params from a link before storing/serving it."""
    parts = urlsplit(url)
    query = urlencode(
        [(k, v) for k, v in parse_qsl(parts.query) if k.lower() not in TRACKING_PARAMS]
    )
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def title_tokens(title: str) -> frozenset:
    words = re.findall(r"[a-z0-9][a-z0-9.\-]*", title.lower())
    return frozenset(w for w in words if w not in STOPWORDS)


def jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class Item:
    title: str
    url: str
    source: str
    category: str
    published: datetime
    summary: str
    alerts: list = field(default_factory=list)
    dupes: list = field(default_factory=list)
    _tokens: frozenset = frozenset()


def load_config(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict) or "sources" not in cfg:
        raise ValueError("sources.yaml must contain a 'sources' list")
    settings = cfg.get("settings") or {}
    cfg["settings"] = {
        "days_back": int(settings.get("days_back", 14)),
        "max_items_per_source": int(settings.get("max_items_per_source", 40)),
        "request_timeout": int(settings.get("request_timeout", 15)),
        "max_response_bytes": int(settings.get("max_response_bytes", 5 * 1024 * 1024)),
        "dedupe_similarity": float(settings.get("dedupe_similarity", 0.75)),
        "output_dir": str(settings.get("output_dir", "output")),
    }
    cfg["keywords"] = [str(k) for k in (cfg.get("keywords") or [])]
    sources = []
    for src in cfg["sources"]:
        name = str(src.get("name", "")).strip()
        url = str(src.get("url", "")).strip()
        category = str(src.get("category", "Uncategorized")).strip()
        if not name or not url.startswith(ALLOWED_SCHEMES):
            log.warning("Skipping invalid source entry: %r", src)
            continue
        sources.append({"name": name, "url": url, "category": category})
    cfg["sources"] = sources
    return cfg


def fetch_feed(source: dict, settings: dict) -> tuple:
    """Fetch one feed with timeout + size cap. Returns (source, bytes|None, error|None)."""
    try:
        with requests.get(
            source["url"],
            headers={"User-Agent": USER_AGENT},
            timeout=settings["request_timeout"],
            stream=True,
        ) as resp:
            resp.raise_for_status()
            limit = settings["max_response_bytes"]
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=65536):
                buf.extend(chunk)
                if len(buf) > limit:
                    return source, None, f"response exceeded {limit} bytes"
            return source, bytes(buf), None
    except requests.RequestException as exc:
        return source, None, str(exc)


def parse_entries(source: dict, payload: bytes, settings: dict, cutoff: datetime) -> list:
    parsed = feedparser.parse(payload)
    items = []
    for entry in parsed.entries[: settings["max_items_per_source"]]:
        link = str(entry.get("link", "")).strip()
        if not link.startswith(ALLOWED_SCHEMES):
            continue
        link = clean_url(link)
        title = strip_html(str(entry.get("title", ""))).strip()
        if not title:
            continue
        ts = entry.get("published_parsed") or entry.get("updated_parsed")
        if ts:
            published = datetime.fromtimestamp(time.mktime(ts), tz=timezone.utc)
        else:
            published = datetime.now(timezone.utc)
        if published < cutoff:
            continue
        summary = strip_html(str(entry.get("summary", "")))[:400]
        items.append(
            Item(
                title=title[:300],
                url=link,
                source=source["name"],
                category=source["category"],
                published=published,
                summary=summary,
                _tokens=title_tokens(title),
            )
        )
    return items


def dedupe(items: list, threshold: float) -> list:
    """Merge same-story coverage by canonical URL, then by title similarity."""
    by_url = {}
    for it in sorted(items, key=lambda i: i.published, reverse=True):
        key = canonical_url(it.url)
        if key in by_url:
            primary = by_url[key]
            primary.dupes.append({"source": it.source, "url": it.url, "title": it.title})
            primary.alerts = list(dict.fromkeys(primary.alerts + it.alerts))
        else:
            by_url[key] = it

    primaries = []
    for it in by_url.values():
        merged = False
        for primary in primaries:
            if primary.source != it.source and jaccard(primary._tokens, it._tokens) >= threshold:
                primary.dupes.append({"source": it.source, "url": it.url, "title": it.title})
                primary.alerts = list(dict.fromkeys(primary.alerts + it.alerts))
                merged = True
                break
        if not merged:
            primaries.append(it)
    return primaries


def tag_keywords(items: list, keywords: list) -> None:
    patterns = [
        # Trailing hyphen continuation allowed so "CVE-2026" matches "CVE-2026-1234".
        (kw, re.compile(r"(?<![\w-])" + re.escape(kw) + r"(?!\w)", re.IGNORECASE))
        for kw in keywords
    ]
    for it in items:
        haystack = f"{it.title} {it.summary}"
        it.alerts = [kw for kw, pat in patterns if pat.search(haystack)]


def render(items: list, statuses: list, keywords: list, out_dir: Path) -> None:
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "keywords": keywords,
        "sources": statuses,
        "items": [
            {
                "title": it.title,
                "url": it.url,
                "source": it.source,
                "category": it.category,
                "published": it.published.isoformat(timespec="seconds"),
                "summary": it.summary,
                "alerts": it.alerts,
                "dupes": it.dupes,
            }
            for it in sorted(items, key=lambda i: i.published, reverse=True)
        ],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "data.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    template = (BASE_DIR / "template.html").read_text(encoding="utf-8")
    # Escape '<' so feed content can never close the <script> block.
    embedded = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    (out_dir / "index.html").write_text(
        template.replace("/*__DATA__*/null", embedded), encoding="utf-8"
    )


def main() -> int:
    cfg = load_config(BASE_DIR / "sources.yaml")
    settings = cfg["settings"]
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings["days_back"])

    items, statuses = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(fetch_feed, src, settings) for src in cfg["sources"]]
        for fut in concurrent.futures.as_completed(futures):
            source, payload, error = fut.result()
            if error:
                log.warning("FAILED  %-28s %s", source["name"], error)
                statuses.append({"name": source["name"], "ok": False, "error": error[:200], "count": 0})
                continue
            entries = parse_entries(source, payload, settings, cutoff)
            log.info("ok      %-28s %d items", source["name"], len(entries))
            statuses.append({"name": source["name"], "ok": True, "error": None, "count": len(entries)})
            items.extend(entries)

    # Tag before dedupe so alerts survive regardless of which outlet wins the merge.
    tag_keywords(items, cfg["keywords"])
    items = dedupe(items, settings["dedupe_similarity"])

    out_dir = BASE_DIR / settings["output_dir"]
    render(items, sorted(statuses, key=lambda s: s["name"].lower()), cfg["keywords"], out_dir)

    ok = sum(1 for s in statuses if s["ok"])
    log.info("Done: %d articles from %d/%d sources -> %s", len(items), ok, len(statuses), out_dir / "index.html")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
