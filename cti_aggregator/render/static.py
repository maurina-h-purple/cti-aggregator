"""Render the static site from the database.

Output: output/index.html (data embedded) and output/data.json. Phase 4 adds
the output/api/v1/*.json files shaped like future API responses.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ..analytics import queries
from ..config import ROOT, Config
from ..models import from_db, to_iso

TEMPLATE = ROOT / "web" / "index.html"
PLACEHOLDER = "/*__DATA__*/null"
ATTRIBUTION = (
    "This product uses the NVD API but is not endorsed or certified by the NVD. "
    "Known Exploited Vulnerabilities: CISA. EPSS scores: FIRST.org. "
    "Threat-actor data: MISP galaxy (incl. MITRE ATT&CK\u00ae groups)."
)


def _atomic_write(path: Path, text: str) -> None:
    """Write to a temp file in the same folder, then swap it in."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def embed_json(data: dict) -> str:
    """JSON safe to place inside <script>: '<' escaped so nothing can close the block."""
    return json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")


def _cve_badge(d: dict) -> dict:
    return {
        "id": d["cve_id"],
        "cvss": d["cvss_score"],
        "severity": d["cvss_severity"],
        "epss": d["epss"],
        "kev": d["kev_date_added"] is not None,
        "ransomware": bool(d["kev_ransomware"]),
    }


def build_page_data(conn: sqlite3.Connection, cfg: Config) -> dict:
    """One card per story: the newest article, with the other outlets as 'also covered by'."""
    rows = queries.latest_articles(conn, days=cfg.settings.days_back)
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
    statuses = [
        {"name": h["name"], "ok": bool(h["ok"]), "error": h["error"],
         "count": h["items_seen"] or 0, "new": h["items_new"] or 0}
        for h in queries.source_health(conn)
    ]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "keywords": list(cfg.keywords),
        "sources": statuses,
        "stats": queries.database_stats(conn),
        "attribution": ATTRIBUTION,
        "items": cards,
    }


def render_site(conn: sqlite3.Connection, cfg: Config, template: Path = TEMPLATE) -> Path:
    data = build_page_data(conn, cfg)
    out = cfg.settings.output_dir
    _atomic_write(out / "data.json", json.dumps(data, ensure_ascii=False, indent=1))
    page = template.read_text(encoding="utf-8")
    if page.count(PLACEHOLDER) != 1:
        raise ValueError(f"{template} must contain exactly one {PLACEHOLDER}")
    _atomic_write(out / "index.html", page.replace(PLACEHOLDER, embed_json(data)))
    return out / "index.html"
