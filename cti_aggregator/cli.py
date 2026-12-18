"""Command-line entry point.

  python -m cti_aggregator run       fetch feeds -> store -> tag -> prune -> render (default)
  python -m cti_aggregator rebuild   re-render the site from the database (no network)
  python -m cti_aggregator retag     recompute watchlist hits for every stored article
  python -m cti_aggregator prune     delete data older than retention_days
  python -m cti_aggregator backup    online SQLite backup to data/backups (7 daily + 4 weekly)
  python -m cti_aggregator stats     print database statistics
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .analytics import queries
from .config import Config, load_config
from .enrich.sanitize import one_line
from .fetch import feeds
from .render.static import render_site
from .store import db, repo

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
        stats = queries.database_stats(conn)
        log.info("Done: %d/%d sources ok, %d new articles, %d watchlist hits, %d pruned; "
                 "%d articles stored -> %s", ok_count, len(cfg.sources), len(new_ids),
                 hits, pruned, stats["articles"], page)
        return 0 if ok_count else 1
    finally:
        conn.close()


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
        log.info("Backup written: %s", repo.backup(conn, cfg.settings.backup_dir))
    finally:
        conn.close()
    return 0


def cmd_stats(cfg: Config) -> int:
    conn = open_db(cfg)
    try:
        out = {"database": str(cfg.settings.db_path), **queries.database_stats(conn),
               "latest_run": queries.latest_run(conn),
               "watchlist_hits_14d": queries.watchlist_hits(conn, 14)}
        print(json.dumps(out, indent=2))
    finally:
        conn.close()
    return 0


COMMANDS = {"run": cmd_run, "rebuild": cmd_rebuild, "retag": cmd_retag,
            "prune": cmd_prune, "backup": cmd_backup, "stats": cmd_stats}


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
