"""Threat-actor catalog building (from MISP galaxy clusters) and article matching.

Many actor aliases are ordinary words ("Silence", "Cobalt", "Equation"), so:
  - exact:   distinctive aliases (digits, CamelCase, punctuation, multi-word, or
             trusted via actor_overrides.yaml) match case-insensitively as whole words.
  - context: single plain words match only in their capitalized form AND only when
             the article also contains threat-actor context ("group", "APT", "hackers"...).
  - aliases claimed by more than one actor are dropped as ambiguous.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

_MITRE_SUFFIX = re.compile(r"\s+-\s+G\d{4}$")
_MITRE_ID = re.compile(r"^G\d{4}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
GENERIC = {
    "unknown", "apt", "group", "team", "hackers", "hacker", "actor", "actors", "threat actor",
    "anonymous", "admin", "test", "the", "spy", "spies", "cyber", "malware", "ransomware",
}
CONTEXT = re.compile(
    r"\b(APT|threat[- ]actors?|threat[- ]groups?|hacking[- ]groups?|hacker[- ]groups?|"
    r"cyber[- ]?espionage|espionage|hackers?|gangs?|crews?|cybercriminals?|cyber[- ]?criminals?|"
    r"operators?|state[- ]sponsored|nation[- ]state|state[- ]backed|campaigns?|ransomware|"
    r"actors?|adversar(?:y|ies)|intrusion[- ]sets?)\b",
    re.IGNORECASE,
)


def _clean(text) -> str:
    return re.sub(r"\s+", " ", str(text)).strip() if isinstance(text, str) else ""


# ---------- overrides ----------

def load_overrides(path: Path) -> dict:
    """actor_overrides.yaml: trusted_aliases, ignored_aliases, extra_actors. Missing file = empty."""
    empty = {"trusted": set(), "ignored": set(), "extra": []}
    if not path.exists():
        return empty
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{path.name} must be a mapping")

    def names(key):
        items = raw.get(key) or []
        if not isinstance(items, list):
            raise ValueError(f"{path.name}: {key} must be a list")
        return {_clean(x).lower() for x in items if _clean(x)}

    extra = []
    for a in raw.get("extra_actors") or []:
        if not isinstance(a, dict) or not _clean(a.get("name")):
            raise ValueError(f"{path.name}: each extra_actors entry needs a name")
        aliases = a.get("aliases") or []
        if not isinstance(aliases, list):
            raise ValueError(f"{path.name}: aliases must be a list")
        extra.append({"name": _clean(a["name"])[:100],
                      "aliases": [_clean(x)[:100] for x in aliases if _clean(x)],
                      "country": _clean(a.get("country"))[:2].upper() or None,
                      "description": _clean(a.get("description"))[:500] or None})
    return {"trusted": names("trusted_aliases"), "ignored": names("ignored_aliases"), "extra": extra}


# ---------- catalog ----------

def classify(alias: str, trusted: set, ignored: set) -> str | None:
    a = _clean(alias)
    low = a.lower()
    if len(a) < 3 or low in ignored or low in GENERIC:
        return None
    if low in trusted:
        return "exact"
    if (any(ch.isdigit() for ch in a) or " " in a or re.search(r"[a-z][A-Z]", a)
            or re.search(r"\w[.\-_]\w", a)):
        return "exact"
    return "context"


def _cluster_values(data) -> list:
    if not isinstance(data, dict) or not isinstance(data.get("values"), list):
        raise ValueError("unexpected MISP galaxy cluster format")
    return [v for v in data["values"] if isinstance(v, dict) and _clean(v.get("value"))]


def build_catalog(clusters: list, overrides: dict) -> list:
    """Merge MISP threat-actor and mitre-intrusion-set clusters into one actor list.

    clusters: parsed JSON documents, in priority order (threat-actor first).
    Returns [{name, mitre_id, country, description, source, aliases: {alias: mode}}].
    """
    actors = []
    by_name = {}   # canonical name (lower) -> actor index
    by_alias = {}  # any name/synonym (lower) -> actor index (first claimant)

    def add(name, synonyms, mitre_id, country, description, source, merge):
        names = [name] + [s for s in synonyms if s]
        hit = by_name.get(name.lower())
        if hit is None and merge:
            # Fold into an existing actor: prefer a canonical-name match, then any alias.
            hit = next((by_name[n.lower()] for n in names if n.lower() in by_name), None)
            if hit is None:
                hit = next((by_alias[n.lower()] for n in names if n.lower() in by_alias), None)
        if hit is None:
            hit = len(actors)
            actors.append({"name": name, "mitre_id": None, "country": None,
                           "description": None, "source": source, "names": []})
            by_name[name.lower()] = hit
        a = actors[hit]
        a["mitre_id"] = a["mitre_id"] or mitre_id
        a["country"] = a["country"] or country
        a["description"] = a["description"] or description
        if source not in a["source"].split("+"):
            a["source"] += "+" + source
        for n in names:
            if n.lower() not in (x.lower() for x in a["names"]):
                a["names"].append(n)
            by_alias.setdefault(n.lower(), hit)

    # The first cluster (MISP threat-actor) defines distinct actors; later clusters
    # (MITRE intrusion sets) are folded into them where names overlap.
    for position, doc in enumerate(clusters):
        for v in _cluster_values(doc):
            meta = v.get("meta") if isinstance(v.get("meta"), dict) else {}
            raw_name = _clean(v["value"])[:100]
            name = _MITRE_SUFFIX.sub("", raw_name)
            mitre_id = meta.get("external_id") if _MITRE_ID.fullmatch(str(meta.get("external_id", ""))) else None
            if not mitre_id and name != raw_name:
                mitre_id = raw_name[-5:]
            synonyms = [_clean(s)[:100] for s in meta.get("synonyms") or [] if isinstance(s, str)]
            country = meta.get("country") if _COUNTRY.fullmatch(str(meta.get("country", ""))) else None
            description = _clean(v.get("description"))[:500] or None
            add(name, synonyms, mitre_id, country, description,
                "mitre" if mitre_id and name != raw_name else "misp", merge=position > 0)
    for e in overrides["extra"]:
        add(e["name"], e["aliases"], None, e["country"], e["description"], "local", merge=False)

    # Drop aliases claimed by more than one actor (keep it only where it is the actor's own name).
    claims = {}
    for i, a in enumerate(actors):
        for n in a["names"]:
            claims.setdefault(n.lower(), set()).add(i)
    out, used_names = [], set()
    for i, a in enumerate(actors):
        if a["name"].lower() in used_names:
            continue
        used_names.add(a["name"].lower())
        aliases = {}
        for n in a["names"]:
            shared = len(claims[n.lower()]) > 1
            if shared and n.lower() != a["name"].lower():
                continue
            mode = classify(n, overrides["trusted"], overrides["ignored"])
            if mode:
                aliases[n] = mode
        out.append({"name": a["name"], "mitre_id": a["mitre_id"], "country": a["country"],
                    "description": a["description"], "source": a["source"], "aliases": aliases})
    return out


# ---------- matching ----------

def _alternation(words) -> str:
    return "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))


class ActorMatcher:
    """Find actor mentions in text. Built once per run from (actor_id, alias, mode) rows."""

    def __init__(self, alias_rows: list):
        self._exact, self._context = {}, {}
        for actor_id, alias, mode in alias_rows:
            (self._exact if mode == "exact" else self._context).setdefault(
                alias.lower() if mode == "exact" else alias, (actor_id, alias))
        self._exact_re = (re.compile(r"(?<![\w-])(" + _alternation(self._exact) + r")(?![\w-])",
                                     re.IGNORECASE) if self._exact else None)
        # Context aliases: capitalized form only, case-sensitive.
        caps = {a[:1].upper() + a[1:]: v for a, v in self._context.items()}
        self._context = caps
        self._context_re = (re.compile(r"(?<![\w-])(" + _alternation(caps) + r")(?![\w-])")
                            if caps else None)

    def match(self, text: str) -> dict:
        """{actor_id: matched_alias}"""
        found = {}
        if self._exact_re:
            for m in self._exact_re.finditer(text):
                actor_id, alias = self._exact[m.group(1).lower()]
                found.setdefault(actor_id, alias)
        if self._context_re and CONTEXT.search(text):
            for m in self._context_re.finditer(text):
                if _inside_longer_name(text, m.start(1), m.end(1)):
                    continue
                actor_id, alias = self._context[m.group(1)]
                found.setdefault(actor_id, alias)
        return found


_WORD_BEFORE = re.compile(r"([A-Za-z][\w\-]*)\s+$")
_WORD_AFTER = re.compile(r"^\s+([A-Za-z][\w\-]*)")


def _inside_longer_name(text: str, start: int, end: int) -> bool:
    """True if a context-only alias is part of a longer capitalized name, e.g. 'PLUME CASTLE'.

    A neighbouring capitalized word counts unless it is itself a context word
    ('Silence Group', 'APT Silence') or the start of a sentence/headline.
    """
    before = _WORD_BEFORE.search(text[max(0, start - 40):start])
    after = _WORD_AFTER.search(text[end:end + 40])
    for m in (before, after):
        if m and m.group(1)[:1].isupper() and not CONTEXT.fullmatch(m.group(1)):
            return True
    return False
