"""CISA Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

import logging
import re

from ..config import Intel
from ..enrich.cves import valid_cve
from ..store import db
from ..store import intel as store
from .http import FetchError, get_json

NAME = "kev"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
log = logging.getLogger(__name__)


def _text(value, limit: int) -> str | None:
    return str(value).strip()[:limit] if isinstance(value, (str, int, float)) and str(value).strip() else None


def _date(value) -> str | None:
    return value if isinstance(value, str) and _DATE.fullmatch(value) else None


def parse_kev(data) -> list:
    """Validate the catalog; entries with a bad CVE ID or date are skipped."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("unexpected KEV format")
    out = []
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict) or not valid_cve(v.get("cveID")):
            continue
        added = _date(v.get("dateAdded"))
        if not added:
            continue
        out.append({
            "cve_id": v["cveID"],
            "date_added": added,
            "due_date": _date(v.get("dueDate")),
            "vendor": _text(v.get("vendorProject"), 100),
            "product": _text(v.get("product"), 100),
            "name": _text(v.get("vulnerabilityName"), 300),
            "description": _text(v.get("shortDescription"), 1000),
            "ransomware": 1 if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else 0,
        })
    return out


def refresh_kev(conn, intel: Intel, force: bool = False) -> str:
    if not force and not store.is_due(conn, NAME, intel.kev_refresh_hours):
        return "not due"
    state = store.source_state(conn, NAME)
    try:
        resp = get_json(intel.kev_url, timeout=intel.request_timeout, max_bytes=intel.max_bytes,
                        etag=state.get("etag"), last_modified=state.get("last_modified"))
        entries = None if resp.not_modified else parse_kev(resp.data)
    except (FetchError, ValueError) as exc:
        with db.transaction(conn):
            store.record_attempt(conn, NAME, ok=False, error=str(exc)[:200])
        log.warning("KEV refresh failed: %s", exc)
        return "failed"
    with db.transaction(conn):
        if entries is not None:
            store.upsert_kev(conn, entries)
        store.record_attempt(conn, NAME, ok=True, etag=resp.etag, last_modified=resp.last_modified,
                             content_hash=resp.content_hash,
                             items=len(entries) if entries is not None else None)
    if entries is None:
        return "unchanged"
    log.info("KEV catalog: %d entries", len(entries))
    return f"{len(entries)} entries"
