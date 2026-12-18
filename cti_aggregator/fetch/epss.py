"""FIRST EPSS scores (probability of exploitation in the next 30 days)."""

from __future__ import annotations

import logging
import re

from ..config import Intel
from ..enrich.cves import valid_cve
from ..store import db
from ..store import intel as store
from .http import FetchError, get_json

NAME = "epss"
MAX_PARAM_CHARS = 1900  # API limit is 2000 characters including commas
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
log = logging.getLogger(__name__)


def batches(cve_ids: list, max_chars: int = MAX_PARAM_CHARS) -> list:
    out, cur, size = [], [], 0
    for c in cve_ids:
        extra = len(c) + (1 if cur else 0)
        if cur and size + extra > max_chars:
            out.append(cur)
            cur, size, extra = [], 0, len(c)
        cur.append(c)
        size += extra
    if cur:
        out.append(cur)
    return out


def _prob(value) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 1.0 else None


def parse_epss(data) -> dict:
    """{cve_id: (epss, percentile, date)}; malformed rows are skipped."""
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("unexpected EPSS format")
    out = {}
    for row in data["data"]:
        if not isinstance(row, dict) or not valid_cve(row.get("cve")):
            continue
        epss, pct = _prob(row.get("epss")), _prob(row.get("percentile"))
        if epss is None or pct is None:
            continue
        date = row.get("date") if isinstance(row.get("date"), str) and _DATE.fullmatch(row["date"]) else None
        out[row["cve"]] = (epss, pct, date)
    return out


def refresh_epss(conn, intel: Intel, force: bool = False) -> str:
    hours = 0 if force else intel.epss_refresh_hours
    todo = store.cves_needing_epss(conn, intel.epss_kev_days, hours)
    if not todo:
        return "nothing to do"
    done = 0
    for batch in batches(todo):
        try:
            resp = get_json(intel.epss_url, timeout=intel.request_timeout, max_bytes=intel.max_bytes,
                            params={"cve": ",".join(batch), "limit": len(batch)})
            scores = parse_epss(resp.data)
        except (FetchError, ValueError) as exc:
            with db.transaction(conn):
                store.record_attempt(conn, NAME, ok=False, error=str(exc)[:200])
            log.warning("EPSS refresh failed after %d CVEs: %s", done, exc)
            return f"failed after {done}"
        with db.transaction(conn):
            store.update_epss(conn, scores, batch)
        done += len(batch)
    with db.transaction(conn):
        store.record_attempt(conn, NAME, ok=True, items=done)
    log.info("EPSS: refreshed %d CVEs", done)
    return f"{done} CVEs"
