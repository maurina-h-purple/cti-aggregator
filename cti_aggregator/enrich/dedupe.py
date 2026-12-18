"""Display-time merging of same-story coverage.

Interim: Phase 2 replaces this with stored "stories" clusters (shared CVEs,
better title similarity). Kept as-is so behavior doesn't change in Phase 1.
"""

from __future__ import annotations

import re

from ..enrich.sanitize import canonical_url
from ..models import sort_key

STOPWORDS = {
    "a", "an", "the", "to", "of", "in", "on", "for", "and", "or", "with",
    "is", "are", "as", "at", "by", "its", "it", "from", "after", "new",
}


def title_tokens(title: str) -> frozenset:
    words = re.findall(r"[a-z0-9][a-z0-9.\-]*", title.lower())
    return frozenset(w for w in words if w not in STOPWORDS)


def jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def dedupe(items: list, threshold: float) -> list:
    """Merge same-story coverage by canonical URL, then by title similarity."""
    by_url = {}
    for it in sorted(items, key=sort_key, reverse=True):
        key = canonical_url(it.url)
        if key in by_url:
            primary = by_url[key]
            primary.dupes.append({"source": it.source, "url": it.url, "title": it.title})
            primary.alerts = list(dict.fromkeys(primary.alerts + it.alerts))
        else:
            by_url[key] = it

    primaries = []
    for it in by_url.values():
        for primary in primaries:
            if primary.source != it.source and jaccard(primary._tokens, it._tokens) >= threshold:
                primary.dupes.append({"source": it.source, "url": it.url, "title": it.title})
                primary.alerts = list(dict.fromkeys(primary.alerts + it.alerts))
                break
        else:
            primaries.append(it)
    return primaries
