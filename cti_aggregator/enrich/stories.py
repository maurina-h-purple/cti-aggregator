"""Group same-event coverage from different outlets into stories.

Two articles from different sources, published within `window` of each other,
are the same story when either:
  - they cite the same CVE and neither is a multi-CVE roundup (<=2 CVEs each,
    or their CVE sets overlap by at least half), or
  - their titles are similar by IDF-weighted word overlap: shared rare words
    ("1Password", "NemesIIS") count far more than common ones ("critical",
    "attack"). Tuned on real headlines: similarity >= 0.45 and shared weight of
    at least ~1.5 "rare words" (relative to corpus size, so it scales).
"""

from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

STOPWORDS = set(
    "a an the to of in on for and or with is are as at by its it from after new over into how "
    "why what who your you more than this that be has have was were will can about up out not no via".split()
)
_TOKEN = re.compile(r"[a-z0-9][a-z0-9.\-]*[a-z0-9]|[a-z0-9]")


def _stem(word: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if len(word) > 4 and word.endswith(suffix):
            return word[: -len(suffix)]
    return word


def title_tokens(title: str) -> frozenset:
    text = title.lower().replace("\u2019", "'")
    return frozenset(_stem(w) for w in _TOKEN.findall(text) if w not in STOPWORDS and len(w) > 1)


@dataclass
class Doc:
    id: int
    source_id: int
    when: datetime
    tokens: frozenset
    cves: frozenset
    story_id: int | None = None


@dataclass
class StoryIndex:
    """In-memory view of recent articles for clustering."""

    docs: list = field(default_factory=list)  # sorted by .when
    idf: dict = field(default_factory=dict)
    times: list = field(default_factory=list)

    @classmethod
    def build(cls, docs: list) -> "StoryIndex":
        docs = sorted(docs, key=lambda d: d.when)
        df = Counter(t for d in docs for t in d.tokens)
        n = max(len(docs), 1)
        return cls(docs=docs, idf={t: math.log((n + 1) / (c + 0.5)) for t, c in df.items()},
                   times=[d.when for d in docs])

    def weight(self, tokens) -> float:
        default = math.log(len(self.docs) + 1) or 1.0  # unseen word: as rare as it gets
        return sum(self.idf.get(t, default) for t in tokens)

    @property
    def rare_word_weight(self) -> float:
        """Weight of a word seen in only one document: the unit for min_shared_words."""
        return math.log((len(self.docs) + 1) / 1.5) or 1.0

    def similarity(self, a: Doc, b: Doc) -> tuple:
        shared = a.tokens & b.tokens
        if not shared:
            return 0.0, 0.0
        w_shared = self.weight(shared)
        smaller = min(self.weight(a.tokens), self.weight(b.tokens)) or 1.0
        return w_shared / smaller, w_shared


def same_cve_event(a: frozenset, b: frozenset) -> bool:
    shared = a & b
    if not shared:
        return False
    return (len(a) <= 2 and len(b) <= 2) or len(shared) / len(a | b) >= 0.5


def best_match(index: StoryIndex, doc: Doc, window_seconds: float,
               min_similarity: float, min_shared_words: float) -> int | None:
    """Story id of the best matching earlier-clustered article from another source, or None."""
    min_shared_weight = min_shared_words * index.rare_word_weight
    lo = bisect.bisect_left(index.times, doc.when - timedelta(seconds=window_seconds))
    hi = bisect.bisect_right(index.times, doc.when + timedelta(seconds=window_seconds))
    best, best_score = None, 0.0
    for other in index.docs[lo:hi]:
        if other.story_id is None or other.id == doc.id or other.source_id == doc.source_id:
            continue
        if same_cve_event(doc.cves, other.cves):
            score = 1.0 + 1e-6  # CVE evidence beats any title match
        else:
            sim, shared = index.similarity(doc, other)
            if sim < min_similarity or shared < min_shared_weight:
                continue
            score = sim
        if score > best_score:
            best, best_score = other.story_id, score
    return best

