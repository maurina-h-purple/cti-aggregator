"""Render the static site from the database.

output/
  index.html, dashboard.html, assets/*      copied from web/ (no inline script or style)
  api/v1/...                                JSON shaped like the future read-only API (Option C)

Every file is written atomically (temp file + replace); meta.json is written last,
so a page that sees a new generated_at also sees the files of that build.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..analytics import queries
from ..config import ROOT, Config
from ..models import from_db, to_iso

WEB = ROOT / "web"
WINDOWS = (7, 30, 90, 365)
TREND_WINDOWS = (7, 30)
ATTRIBUTION = (
    "This product uses the NVD API but is not endorsed or certified by the NVD. "
    "Known Exploited Vulnerabilities: CISA. EPSS scores: FIRST.org. "
    "Threat-actor data: MISP galaxy (incl. MITRE ATT&CK\u00ae groups)."
)


def _atomic_write(path: Path, data: bytes) -> None:
    """Write to a temp file in the same folder, then swap it in.

    On Windows the swap fails while another process holds the target open
    (e.g. a browser or the server mid-read), so retry briefly.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        for attempt in range(20):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.1)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _write_json(path: Path, obj) -> None:
    _atomic_write(path, json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _cve_badge(d: dict) -> dict:
    return {
        "id": d["cve_id"],
        "cvss": d["cvss_score"],
        "severity": d["cvss_severity"],
        "epss": d["epss"],
        "kev": d["kev_date_added"] is not None,
        "ransomware": bool(d["kev_ransomware"]),
    }


def story_cards(conn: sqlite3.Connection, days: int) -> list:
    """One card per story: the newest article, with the other outlets as 'also covered by'."""
    rows = queries.latest_articles(conn, days=days)
    details = queries.cve_details(conn, (c for r in rows for c in r["cves"]))
    cards, by_story = [], {}
    for r in rows:  # newest first
        key = r["story_id"] if r["story_id"] is not None else f"a{r['id']}"
        if key in by_story:
            card = by_story[key]
            card["dupes"].append({"source": r["source"], "url": r["url"], "title": r["title"]})
            card["alerts"] = sorted(set(card["alerts"]) | set(r["keywords"]))
            card["actors"] = sorted(set(card["actors"]) | set(r["actors"]))
            for c in r["cves"]:
                if c not in card["_cves"]:
                    card["_cves"].append(c)
            continue
        card = {
            "title": r["title"], "url": r["url"], "source": r["source"], "category": r["category"],
            "published": to_iso(from_db(r["published_at"])),
            "fetched_at": to_iso(from_db(r["fetched_at"])),
            "summary": r["summary"], "alerts": list(r["keywords"]), "actors": list(r["actors"]),
            "dupes": [], "_cves": list(r["cves"]),
        }
        by_story[key] = card
        cards.append(card)
    for card in cards:
        card["cves"] = [_cve_badge(details[c]) for c in card.pop("_cves") if c in details]
    return cards


def build_api(conn: sqlite3.Connection, cfg: Config) -> dict:
    """{relative path: JSON-able object} for everything under api/v1/."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    files = {
        "stories/latest.json": {"generated_at": now, "days": cfg.settings.days_back,
                                "items": story_cards(conn, cfg.settings.days_back)},
        "sources/health.json": {"generated_at": now, "sources": queries.source_health_detail(conn)},
    }
    for w in WINDOWS:
        files[f"kpis/{w}d.json"] = queries.kpis(conn, w)
        files[f"volume/daily-{w}d.json"] = queries.volume_daily(conn, w)
        files[f"cves/critical-{w}d.json"] = {"days": w, "cves": queries.critical_cves_detail(conn, w, 25)}
        files[f"cves/kev-new-{w}d.json"] = {"days": w, "entries": queries.new_kev_detail(conn, w)}
        files[f"actors/top-{w}d.json"] = queries.actor_activity(conn, w, 15)
        files[f"watchlist/hits-{w}d.json"] = queries.watchlist_daily(conn, w)
    for w in TREND_WINDOWS:
        files[f"trends/terms-{w}d.json"] = queries.trending_terms(conn, w)
    stats = queries.database_stats(conn)
    files["meta.json"] = {
        "generated_at": now, "version": __version__, "windows": list(WINDOWS),
        "trend_windows": list(TREND_WINDOWS), "days_back": cfg.settings.days_back,
        "stats": stats, "latest_run": queries.latest_run(conn),
        "intel": queries.intel_status(conn), "keywords": list(cfg.keywords),
        "attribution": ATTRIBUTION,
    }
    return files


def copy_web(out: Path, web: Path = WEB) -> None:
    for src in sorted(web.rglob("*")):
        if src.is_file() and not src.name.startswith("."):
            _atomic_write(out / src.relative_to(web), src.read_bytes())


def render_site(conn: sqlite3.Connection, cfg: Config, web: Path = WEB) -> Path:
    out = cfg.settings.output_dir
    copy_web(out, web)
    files = build_api(conn, cfg)
    meta = files.pop("meta.json")
    for rel, obj in files.items():
        _write_json(out / "api" / "v1" / rel, obj)
    _write_json(out / "api" / "v1" / "meta.json", meta)  # last: marks the build complete
    legacy = out / "data.json"  # replaced by api/v1/stories/latest.json
    if legacy.exists():
        legacy.unlink()
    return out / "dashboard.html"
