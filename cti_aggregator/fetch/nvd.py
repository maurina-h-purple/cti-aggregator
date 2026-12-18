"""NVD CVE API 2.0: CVSS score, severity, CWE and description for CVEs in the news.

This product uses the NVD API but is not endorsed or certified by the NVD.
"""

from __future__ import annotations

import logging
import re
import time

from ..config import Intel
from ..credentials import redact
from ..enrich.cves import valid_cve
from ..store import db
from ..store import intel as store
from .http import FetchError, get_json

NAME = "nvd"
# Seconds between requests: NVD allows 5 req / 30 s without a key, 50 / 30 s with one.
INTERVAL_NO_KEY = 6.5
INTERVAL_WITH_KEY = 0.7
_METRIC_ORDER = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                 ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
_CWE = re.compile(r"^CWE-\d{1,5}$")
_SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
log = logging.getLogger(__name__)


def _score(metric: dict):
    data = metric.get("cvssData") if isinstance(metric.get("cvssData"), dict) else {}
    try:
        score = float(data.get("baseScore"))
    except (TypeError, ValueError):
        return None, None
    if not 0.0 <= score <= 10.0:
        return None, None
    sev = data.get("baseSeverity") or metric.get("baseSeverity")  # v2 keeps it outside cvssData
    sev = sev.upper() if isinstance(sev, str) and sev.upper() in _SEVERITIES else None
    return score, sev


def parse_nvd(data, cve_id: str) -> dict | None:
    """Extract the fields we keep. None if NVD has no record for this CVE."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("unexpected NVD format")
    for item in data["vulnerabilities"]:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or cve.get("id") != cve_id:
            continue
        rec = {"description": None, "cvss_score": None, "cvss_severity": None,
               "cvss_version": None, "cvss_type": None, "cwe": None,
               "status": str(cve.get("vulnStatus", ""))[:40] or None,
               "published": str(cve.get("published", ""))[:19] + "Z" if cve.get("published") else None}
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en" and isinstance(d.get("value"), str):
                rec["description"] = d["value"].strip()[:1000]
                break
        metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
        for key, version in _METRIC_ORDER:
            entries = [m for m in metrics.get(key) or [] if isinstance(m, dict)]
            # NVD's own ("Primary") score first, then the CNA's ("Secondary").
            for m in sorted(entries, key=lambda m: m.get("type") != "Primary"):
                score, sev = _score(m)
                if score is not None:
                    rec.update(cvss_score=score, cvss_severity=sev, cvss_version=version,
                               cvss_type="Primary" if m.get("type") == "Primary" else "Secondary")
                    break
            if rec["cvss_score"] is not None:
                break
        for w in cve.get("weaknesses") or []:
            for d in (w.get("description") or []) if isinstance(w, dict) else []:
                value = d.get("value") if isinstance(d, dict) else None
                if isinstance(value, str) and _CWE.fullmatch(value):
                    rec["cwe"] = value
                    break
            if rec["cwe"]:
                break
        return rec
    return None


def refresh_nvd(conn, intel: Intel, api_key: str | None, sleep=time.sleep) -> str:
    todo = store.cves_needing_nvd(conn, intel.nvd_max_lookups_per_run,
                                  intel.nvd_recheck_unscored_hours, intel.nvd_recheck_scored_days)
    if not todo:
        return "nothing to do"
    interval = INTERVAL_WITH_KEY if api_key else INTERVAL_NO_KEY
    headers = {"apiKey": api_key} if api_key else None
    done = 0
    for i, cve_id in enumerate(todo):
        if not valid_cve(cve_id):
            continue
        if i:
            sleep(interval)
        try:
            resp = get_json(intel.nvd_url, timeout=intel.request_timeout, max_bytes=intel.max_bytes,
                            params={"cveId": cve_id}, headers=headers)
            rec = parse_nvd(resp.data, cve_id)
        except (FetchError, ValueError) as exc:
            msg = redact(str(exc), api_key)[:200]
            with db.transaction(conn):
                store.record_attempt(conn, NAME, ok=False, error=msg)
            if getattr(exc, "status", None) == 404:
                with db.transaction(conn):
                    store.update_nvd(conn, cve_id, None)
                continue
            log.warning("NVD lookups stopped after %d of %d: %s", done, len(todo), msg)
            return f"stopped after {done}"
        with db.transaction(conn):
            store.update_nvd(conn, cve_id, rec)
        done += 1
    with db.transaction(conn):
        store.record_attempt(conn, NAME, ok=True, items=done)
    log.info("NVD: looked up %d CVEs (%s)", done, "API key" if api_key else "no API key")
    return f"{done} CVEs"
