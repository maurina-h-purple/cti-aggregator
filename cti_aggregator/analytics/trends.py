"""Trending topics: terms whose share of stories is well above their usual share.

Counted per story (one event covered by five outlets counts once), from headlines.
Terms are single words and two-word phrases ("Patch Tuesday", "supply chain").
A term trends when its share of stories in the current window is clearly higher
than in the baseline window just before it; generic words ("attack", "flaw")
appear at a steady rate and so never trend.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-+]*[A-Za-z0-9+]|[A-Za-z0-9]")
STOP = set("""
a an the to of in on for and or with is are as at by its it from after new over into how why what who
your you more than this that be has have was were will can about up out not no via vs amid against
says say said report reports reported warns warn warning just now get gets got make makes use uses
used using one two three four five first second last next year years week weeks day days month
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday jan feb mar apr jun jul aug sep sept oct nov dec
here there their they them our we us his her he she all any some most many much may could would should
including include includes under enable enables enabled adds add added allow allows allowed across
https http www stormcast podcast podcastdetail episode isc catalog
also still even back off down only between while when where which whose than then these those
""".split())
# Security-news boilerplate: present every week, never a topic on its own.
GENERIC = set("""
attack hacker hack hacked hacking exploit exploited exploitation exploiting flaw bug vulnerability vulnerable
critical severe security cyber cybersecurity cyberattack threat threats actor malware breach breached
data code execution remote rce patch patched fix fixed fixes update updated warn target targeted targeting
hit hits campaign campaigns attacker attackers user users customer customers account accounts company
companies firm firms researcher researchers found find discloses disclosed disclose reveal reveals revealed
fake abuse abused abuses tool tools system systems device devices server servers network networks
attack-surface access service services platform platforms software app apps open source zero-day
active actively issue issues risk risks impact impacted million billion new latest week
exposed exposing exposure advisory advisories bulletin number
""".split())
# Days and months are stopwords on their own, but these phrases are real topics.
KEEP_PHRASES = {"patch tuesday"}


def _norm(word: str) -> str:
    """Lowercase + light singularization, used only to recognize generic words
    ('Attacks' -> 'attack'). Topic keys keep their spelling ('Siemens' stays 'siemens')."""
    w = word.lower()
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 4 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def _tokens(title: str) -> list:
    return [m.group(0) for m in _WORD.finditer(title.replace("\u2019", "'"))]


def story_terms(title: str) -> dict:
    """{normalized term: surface form} for one headline (words and adjacent-word phrases)."""
    toks = _tokens(title)
    out = {}

    def skip(t):
        low = t.lower()
        return (len(low) < 3 or low in STOP or _norm(t) in GENERIC or low.count(".") >= 2
                or low.replace(".", "").replace("-", "").replace(",", "").isdigit())

    for t in toks:
        if not skip(t):
            out.setdefault(t.lower(), t)
    for a, b in zip(toks, toks[1:]):
        phrase = low = f"{a.lower()} {b.lower()}"
        if low in KEEP_PHRASES:
            out.setdefault(low, f"{a} {b}")
        # A phrase counts if at least one word is a real topic word and neither is a stopword.
        elif (a.lower() not in STOP and b.lower() not in STOP and len(a) > 1 and len(b) > 1
              and a.count(".") < 2 and b.count(".") < 2
              and not a.isdigit() and not b.isdigit() and not (skip(a) and skip(b))):
            out.setdefault(phrase, f"{a} {b}")
    return out


def baseline_ready(n_recent: int, n_base: int) -> bool:
    """Lift is only meaningful once the baseline holds a few weeks of stories."""
    return n_base >= max(100, 2 * n_recent)


def trending(recent: dict, baseline: dict, n_recent: int, n_base: int,
             min_count: int, min_lift: float = 1.5, limit: int = 20) -> list:
    """recent/baseline: {term: set(story_ids)} ; returns ranked trend rows.

    lift = recent share / baseline share, smoothed so a term never seen before
    is treated as if it had appeared in half a story in the baseline. While the
    baseline is too thin to trust, rows are ranked by mentions instead.
    """
    ready = baseline_ready(n_recent, n_base)
    if n_recent == 0:
        return []
    eps = 0.5 / max(n_base, 1)
    rows = []
    for term, stories in recent.items():
        count = len(stories)
        if count < min_count:
            continue
        base = len(baseline.get(term, ()))
        share, base_share = count / n_recent, base / max(n_base, 1)
        lift = (share + eps) / (base_share + eps)
        if ready and lift < min_lift:
            continue
        rows.append({"term": term, "count": count, "baseline_count": base,
                     "share": share, "baseline_share": base_share, "lift": lift,
                     "score": lift * math.log2(1 + count) if ready else count})
    rows.sort(key=lambda r: (-r["score"], -r["count"], r["term"]))
    # Drop a word when a phrase containing it covers (nearly) the same stories.
    kept, phrases = [], []
    for r in rows:
        if " " in r["term"]:
            phrases.append(r)
    for r in rows:
        if " " not in r["term"]:
            covered = any(r["term"] in p["term"].split() and
                          len(recent[p["term"]] & recent[r["term"]]) >= 0.8 * r["count"]
                          for p in phrases)
            if covered:
                continue
        kept.append(r)
        if len(kept) >= limit:
            break
    return kept


def collect(rows) -> tuple:
    """rows: (story_id, title) -> ({term: set(story_ids)}, {term: Counter(surface forms)})"""
    terms, surface = defaultdict(set), defaultdict(Counter)
    for story_id, title in rows:
        for norm, form in story_terms(title).items():
            terms[norm].add(story_id)
            surface[norm][form] += 1
    return terms, surface
