"""SQLite connection handling and schema migrations.

Rules: every query uses ? placeholders (never string formatting); WAL mode so
a future read-only API (Option C) can read while the fetcher writes.
"""

from __future__ import annotations

import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from ..models import to_db

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
log = logging.getLogger(__name__)


def connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    """Open the database. isolation_level=None: transactions are explicit (see transaction())."""
    if readonly:
        conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True,
                               isolation_level=None)
    else:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    if not readonly:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    """BEGIN IMMEDIATE ... COMMIT, or ROLLBACK on any exception."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def schema_version(conn: sqlite3.Connection) -> int:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version ("
        " version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()
    return int(row[0])


def migrate(conn: sqlite3.Connection, migrations_dir: Path = MIGRATIONS_DIR) -> int:
    """Apply pending NNN_*.sql migrations in order, each in its own transaction."""
    current = schema_version(conn)
    for path in sorted(migrations_dir.glob("[0-9][0-9][0-9]_*.sql")):
        version = int(path.name[:3])
        if version <= current:
            continue
        log.info("Applying migration %s", path.name)
        # Migration files are part of the code base (trusted), never user input.
        # executescript leaves our explicit BEGIN open, so the version row is
        # committed atomically with the schema change.
        try:
            conn.executescript("BEGIN IMMEDIATE;\n" + path.read_text(encoding="utf-8"))
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                (version, to_db(datetime.now(timezone.utc))),
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            log.error("Migration %s failed; rolled back", path.name)
            raise
        conn.execute("COMMIT")
        current = version
    return current
