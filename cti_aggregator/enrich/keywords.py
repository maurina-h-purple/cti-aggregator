"""Watchlist keyword matching (case-insensitive, whole word/phrase)."""

from __future__ import annotations

import re


def compile_keywords(keywords) -> list:
    # Trailing-hyphen continuation allowed so "CVE-2026" matches "CVE-2026-1234".
    return [
        (kw, re.compile(r"(?<![\w-])" + re.escape(kw) + r"(?!\w)", re.IGNORECASE))
        for kw in keywords
    ]


def match_keywords(text: str, compiled: list) -> list:
    return [kw for kw, pat in compiled if pat.search(text)]


def tag_keywords(items: list, keywords) -> None:
    compiled = compile_keywords(keywords)
    for it in items:
        it.alerts = match_keywords(f"{it.title} {it.summary}", compiled)
