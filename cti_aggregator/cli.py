"""Command-line entry point.

  python -m cti_aggregator run            fetch feeds + intel -> store -> enrich -> prune -> render (default)
  python -m cti_aggregator intel          refresh KEV, EPSS, NVD and actor data now (ignores intervals)
  python -m cti_aggregator rebuild        re-render the site from the database (no network)
  python -m cti_aggregator retag          recompute watchlist hits for every stored article
  python -m cti_aggregator reprocess      redo CVE/actor extraction and story grouping for all articles
  python -m cti_aggregator prune          delete data older than retention_days
  python -m cti_aggregator backup         online SQLite backup to data/backups (keeps the newest backup_keep)
  python -m cti_aggregator stats          print database statistics
  python -m cti_aggregator serve          dashboard on http://127.0.0.1:8080/ (local only; Ctrl+C to stop)
  python -m cti_aggregator set-nvd-key    store the NVD API key in Windows Credential Manager (prompted)
  python -m cti_aggregator clear-nvd-key  remove the stored NVD API key
"""

from __future__ import annotations

import argparse
import concurrent.futures
import getpass
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import credentials
from .analytics import queries
from .config import Config, load_config
from .enrich.actors import ActorMatcher
from .enrich.sanitize import one_line
from .fetch import actors as actor_fetch
from .fetch import epss, feeds, kev, nvd
from .render.static import render_site
from .store import db, repo
from .store import intel as intel_store

log = logging.getLogger("cti_aggregator")


def setup_logging(log_dir: Path, verbose: bool = False) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    file_handler = RotatingFileHandler(log_dir / "cti.log", maxBytes=1_000_000,
                                       backupCount=5, encoding="utf-8")
    file_handler.setFormatter(fmt)
    root.addHandler(file_handler)
    if sys.stderr is not None:  # pythonw.exe (scheduled runs) has no console
        console = logging.StreamHandler()
        console.setFormatter(logging.Formatter("%(levelname)-7s %(message)s"))
        root.addHandler(console)


def open_db(cfg: Config):
    conn = db.connect(cfg.settings.db_path)
    db.migrate(conn)
    return conn


def _safely(label: str, fn, *args, **kwargs):
    """Intel steps must never break the news run: log and carry on."""
    try:
        return fn(*args, **kwargs)
    except Exception:
        log.exception("%s failed", label)
        return None


def _matcher(conn) -> ActorMatcher | None:
    rows = intel_store.load_aliases(conn)
    return ActorMatcher(rows) if rows else None


def refresh_reference_data(conn, cfg: Config, force: bool = False) -> bool:
    """Actors + KEV (needed before enrichment). Returns True if the actor catalog changed."""
    changed = _safely("Actor catalog refresh", actor_fetch.refresh_actors, conn, cfg.intel,
                      cfg.settings.data_dir / "cache", force)
    _safely("KEV refresh", kev.refresh_kev, conn, cfg.intel, force)
    return bool(changed)


def enrich(conn, cfg: Config, actors_changed: bool, rematch_all: bool = False) -> dict:
    i = cfg.intel
    with db.transaction(conn):
        matcher = _matcher(conn)
        rematched = repo.rematch_all_actors(conn, matcher) if (actors_changed or rematch_all) else 0
        enriched = repo.enrich_pending(conn, matcher)
        clustered = repo.cluster_stories(conn, i.story_window_hours, i.story_min_similarity,
                                         i.story_min_shared_words)
    return {"enriched": enriched, "clustered": clustered, "rematched": rematched}


def refresh_scores(conn, cfg: Config, force: bool = False) -> None:
    """EPSS + NVD for CVEs found during enrichment."""
    _safely("EPSS refresh", epss.refresh_epss, conn, cfg.intel, force)
    key = credentials.get_nvd_key()
    _safely("NVD lookups", nvd.refresh_nvd, conn, cfg.intel, key)


def cmd_run(cfg: Config) -> int:
    s = cfg.settings
    feeds.use_os_trust_store()
    conn = open_db(cfg)
    try:
        with db.transaction(conn):
            source_ids = repo.sync_sources(conn, cfg.sources)
            keywords_changed = repo.sync_keywords(conn, cfg.keywords)
            run_id = repo.start_run(conn)

        cutoff = datetime.now(timezone.utc) - timedelta(days=s.days_back)
        ok_count, new_ids = 0, []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(feeds.fetch_feed, src, s) for src in cfg.sources]
                for fut in concurrent.futures.as_completed(futures):
                    result = fut.result()
                    name = result.source["name"]
                    sid = source_ids[name]
                    if result.error:
                        log.warning("FAILED  %-28s %s", name, one_line(result.error, 200))
                        with db.transaction(conn):
                            repo.record_source_result(conn, run_id, sid, False,
                                                      one_line(result.error, 200), 0, 0)
                        continue
                    items = feeds.parse_entries(result.source, result.payload, s, cutoff)
                    with db.transaction(conn):
                        ids = repo.insert_articles(conn, sid, items)
                        repo.record_source_result(conn, run_id, sid, True, None, len(items), len(ids))
                    ok_count += 1
                    new_ids += ids
                    log.info("ok      %-28s %3d items, %3d new", name, len(items), len(ids))

            actors_changed = refresh_reference_data(conn, cfg)
            stats = enrich(conn, cfg, actors_changed)
            refresh_scores(conn, cfg)

            with db.transaction(conn):
                hits = repo.tag_articles(conn, None if keywords_changed else new_ids)
                pruned = repo.prune(conn, s.retention_days)
                status = "ok" if ok_count == len(cfg.sources) else ("partial" if ok_count else "failed")
                repo.finish_run(conn, run_id, status, len(new_ids))
        except BaseException:
            with db.transaction(conn):
                repo.finish_run(conn, run_id, "failed", len(new_ids))
            raise

        if keywords_changed:
            log.info("Watchlist changed: retagged all stored articles")
        page = render_site(conn, cfg)
        totals = queries.database_stats(conn)
        log.info("Done: %d/%d sources ok, %d new articles, %d enriched, %d grouped into stories, "
                 "%d watchlist hits, %d pruned; %d articles in %d stories -> %s",
                 ok_count, len(cfg.sources), len(new_ids), stats["enriched"], stats["clustered"],
                 hits, pruned, totals["articles"], totals["stories"], page)
        return 0 if ok_count else 1
    finally:
        conn.close()


def cmd_intel(cfg: Config) -> int:
    feeds.use_os_trust_store()
    conn = open_db(cfg)
    try:
        actors_changed = refresh_reference_data(conn, cfg, force=True)
        enrich(conn, cfg, actors_changed)
        refresh_scores(conn, cfg, force=True)
        render_site(conn, cfg)
        for row in queries.intel_status(conn):
            log.info("%-40s last success %s, items %s%s", row["name"], row["last_success"],
                     row["items"], f", last error: {row['last_error']}" if row["last_error"] else "")
    finally:
        conn.close()
    return 0


def cmd_reprocess(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        with db.transaction(conn):
            conn.execute("UPDATE articles SET enriched_version = 0, story_id = NULL")
            conn.execute("DELETE FROM stories")
        stats = enrich(conn, cfg, actors_changed=False, rematch_all=True)
        log.info("Reprocessed %d articles into stories", stats["clustered"])
        render_site(conn, cfg)
    finally:
        conn.close()
    return 0


def cmd_serve(cfg: Config) -> int:
    from .serve import serve
    if not (cfg.settings.output_dir / "api" / "v1" / "meta.json").exists():
        conn = open_db(cfg)
        try:
            render_site(conn, cfg)  # first start: build the pages so there is something to show
        finally:
            conn.close()
    try:
        serve(cfg.settings.output_dir, cfg.settings.serve_port)
    except OSError as exc:
        log.error("Could not start the dashboard server on 127.0.0.1:%d (%s). "
                  "Is it already running, or is the port used by another program?",
                  cfg.settings.serve_port, exc.strerror or exc)
        return 1
    except KeyboardInterrupt:
        log.info("Dashboard server stopped")
    return 0


def cmd_set_nvd_key(cfg: Config) -> int:
    value = getpass.getpass("NVD API key (input hidden): ").strip()
    try:
        credentials.set_nvd_key(value)
    except ValueError as exc:
        print(exc)
        return 1
    print("Stored in the OS credential store. It will be used from the next run.")
    return 0


def cmd_clear_nvd_key(cfg: Config) -> int:
    print("Removed." if credentials.clear_nvd_key() else "No stored key found.")
    return 0


def cmd_rebuild(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        log.info("Rendered %s", render_site(conn, cfg))
    finally:
        conn.close()
    return 0


def cmd_retag(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        with db.transaction(conn):
            repo.sync_keywords(conn, cfg.keywords)
            hits = repo.tag_articles(conn, None)
        log.info("Retagged all articles: %d watchlist hits", hits)
        render_site(conn, cfg)
    finally:
        conn.close()
    return 0


def cmd_prune(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        with db.transaction(conn):
            n = repo.prune(conn, cfg.settings.retention_days)
        log.info("Pruned %d articles older than %d days", n, cfg.settings.retention_days)
    finally:
        conn.close()
    return 0


def cmd_backup(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        path = repo.backup(conn, cfg.settings.backup_dir, cfg.settings.backup_keep)
        log.info("Backup written: %s (keeping the newest %d)", path, cfg.settings.backup_keep)
    finally:
        conn.close()
    return 0


def cmd_stats(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        out = {"database": str(cfg.settings.db_path), **queries.database_stats(conn),
               "nvd_api_key_configured": credentials.get_nvd_key() is not None,
               "latest_run": queries.latest_run(conn),
               "watchlist_hits_14d": queries.watchlist_hits(conn, 14),
               "top_cves_30d": queries.critical_cves(conn, 30, 5),
               "top_actors_30d": queries.top_actors(conn, 30, 5),
               "intel_sources": queries.intel_status(conn)}
        print(json.dumps(out, indent=2))
    finally:
        conn.close()
    return 0


COMMANDS = {"run": cmd_run, "intel": cmd_intel, "rebuild": cmd_rebuild, "retag": cmd_retag,
            "reprocess": cmd_reprocess, "prune": cmd_prune, "backup": cmd_backup,
            "stats": cmd_stats, "serve": cmd_serve,
            "set-nvd-key": cmd_set_nvd_key, "clear-nvd-key": cmd_clear_nvd_key}


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cti_aggregator", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", default="run", choices=sorted(COMMANDS))
    parser.add_argument("--config", type=Path, default=None, help="path to sources.yaml")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    setup_logging(cfg.settings.log_dir, args.verbose)
    try:
        return COMMANDS[args.command](cfg)
    except Exception:
        log.exception("Command %r failed", args.command)
        return 2
