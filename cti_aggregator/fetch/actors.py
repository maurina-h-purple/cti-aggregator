"""Threat-actor catalog refresh from MISP galaxy clusters (incl. MITRE ATT&CK groups).

Downloads are conditional (ETag) and cached in data/cache so that an edit to
actor_overrides.yaml can rebuild the catalog without re-downloading.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

from ..config import Intel
from ..enrich.actors import build_catalog, load_overrides
from ..store import db
from ..store import intel as store
from .http import FetchError, get_json

NAME = "actors"
log = logging.getLogger(__name__)


def _source_name(url: str) -> str:
    return "actors:" + url.rsplit("/", 1)[-1][:80]


def _cache_path(cache_dir: Path, url: str) -> Path:
    return cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".json")


def _overrides_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "none"


def refresh_actors(conn, intel: Intel, cache_dir: Path, force: bool = False) -> bool:
    """Returns True when the actor catalog changed (caller re-matches all articles)."""
    overrides_hash = _overrides_hash(intel.overrides_path)
    state = store.source_state(conn, NAME)
    overrides_changed = state.get("etag") != overrides_hash  # etag column reused for the overrides hash
    have_actors = conn.execute("SELECT EXISTS (SELECT 1 FROM actors)").fetchone()[0]
    if not (force or overrides_changed or not have_actors
            or store.is_due(conn, NAME, intel.actors_refresh_hours)):
        return False

    cache_dir.mkdir(parents=True, exist_ok=True)
    clusters = []
    for url in intel.actor_urls:
        name, cache = _source_name(url), _cache_path(cache_dir, url)
        src = store.source_state(conn, name)
        try:
            resp = get_json(url, timeout=intel.request_timeout, max_bytes=intel.max_bytes,
                            etag=src.get("etag") if cache.exists() else None)
            if resp.not_modified:
                data = json.loads(cache.read_text(encoding="utf-8"))
            else:
                data = resp.data
                tmp = cache.with_suffix(".tmp")
                tmp.write_text(json.dumps(data), encoding="utf-8")
                tmp.replace(cache)
            with db.transaction(conn):
                store.record_attempt(conn, name, ok=True, etag=resp.etag,
                                     content_hash=resp.content_hash)
        except (FetchError, ValueError, OSError) as exc:
            with db.transaction(conn):
                store.record_attempt(conn, name, ok=False, error=str(exc)[:200])
            if not cache.exists():
                log.warning("Actor data %s unavailable: %s", name, exc)
                with db.transaction(conn):
                    store.record_attempt(conn, NAME, ok=False, error=f"{name}: {exc}"[:200])
                return False
            log.warning("Actor data %s refresh failed (%s); using cached copy", name, exc)
            data = json.loads(cache.read_text(encoding="utf-8"))
        clusters.append(data)

    try:
        catalog = build_catalog(clusters, load_overrides(intel.overrides_path))
    except ValueError as exc:
        with db.transaction(conn):
            store.record_attempt(conn, NAME, ok=False, error=str(exc)[:200])
        log.error("Actor catalog not rebuilt: %s", exc)
        return False
    catalog_hash = hashlib.sha256(json.dumps(catalog, sort_keys=True).encode()).hexdigest()
    changed = catalog_hash != state.get("content_hash") or not have_actors
    with db.transaction(conn):
        if changed:
            store.replace_actors(conn, catalog)
        store.record_attempt(conn, NAME, ok=True, etag=overrides_hash, content_hash=catalog_hash,
                             items=len(catalog))
    if changed:
        log.info("Threat-actor catalog updated: %d actors", len(catalog))
    return changed
