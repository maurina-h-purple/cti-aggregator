"""CVE identifier handling."""

from __future__ import annotations

import re

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CVE_IN_TEXT = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
_DASHES = re.compile(r"[\u2010-\u2015\u2212]")  # typographic hyphens/dashes used in headlines


def valid_cve(value) -> bool:
    return isinstance(value, str) and bool(CVE_ID_RE.fullmatch(value))


def extract_cves(text: str) -> list:
    """Distinct, normalized CVE IDs in order of first appearance."""
    seen = {}
    for year, num in _CVE_IN_TEXT.findall(_DASHES.sub("-", text or "")):
        seen.setdefault(f"CVE-{year}-{num}", None)
    return list(seen)
