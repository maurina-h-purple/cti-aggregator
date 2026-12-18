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
from ..enrich.dedupe import dedupe, title_tokens
from ..models import Item, from_db, sort_key, to_iso

TEMPLATE = ROOT / "web" / "index.html"
PLACEHOLDER = "/*__DATA__*/null"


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


def build_page_data(conn: sqlite3.Connection, cfg: Config) -> dict:
    s = cfg.settings
    items = []
    for row in queries.latest_articles(conn, days=s.days_back):
        items.append(Item(
            id=row["id"], title=row["title"], url=row["url"], source=row["source"],
            category=row["category"], published=from_db(row["published_at"]),
            fetched_at=from_db(row["fetched_at"]), summary=row["summary"],
            alerts=row["keywords"], _tokens=title_tokens(row["title"]),
        ))
    items = sorted(dedupe(items, s.dedupe_similarity), key=sort_key, reverse=True)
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
        "items": [
            {
                "title": it.title, "url": it.url, "source": it.source,
                "category": it.category, "published": to_iso(it.published),
                "fetched_at": to_iso(it.fetched_at), "summary": it.summary,
                "alerts": it.alerts, "dupes": it.dupes,
            }
            for it in items
        ],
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
