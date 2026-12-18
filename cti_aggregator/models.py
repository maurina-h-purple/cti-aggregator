"""Shared data types."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Item:
    """One article as parsed from a feed or loaded from the database."""

    title: str
    url: str
    source: str
    category: str
    published: datetime | None  # None when the feed gives no usable date
    fetched_at: datetime
    summary: str
    alerts: list = field(default_factory=list)
    dupes: list = field(default_factory=list)
    id: int | None = None
    _tokens: frozenset = frozenset()


def sort_key(it: Item) -> tuple:
    """Newest first (with reverse=True); undated items sort after dated ones."""
    return (it.published is not None, it.published or it.fetched_at)


# ---- Timestamp storage format: ISO-8601 UTC with 'Z', lexicographically sortable.

def to_db(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_db(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def to_iso(dt: datetime | None) -> str | None:
    """Format used in the JSON the browser reads."""
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds") if dt else None
