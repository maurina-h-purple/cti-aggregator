"""Load and validate sources.yaml.

The config file is trusted-but-verified: it is loaded with yaml.safe_load (no
object construction), every numeric setting is range-checked, and only
http/https source URLs are accepted. Secrets never live here (see plan:
Windows Credential Manager via keyring, added in Phase 2).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "sources.yaml"
ALLOWED_SCHEMES = ("http://", "https://")

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    days_back: int
    max_items_per_source: int
    request_timeout: int
    max_response_bytes: int
    dedupe_similarity: float
    retention_days: int
    data_dir: Path
    output_dir: Path
    log_dir: Path

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cti.db"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"


@dataclass(frozen=True)
class Config:
    settings: Settings
    keywords: tuple
    sources: tuple  # of dicts: name, url, category


def _bounded(raw: dict, key: str, default, lo, hi, cast):
    value = cast(raw.get(key, default))
    if not lo <= value <= hi:
        raise ValueError(f"settings.{key}={value!r} is outside the allowed range {lo}..{hi}")
    return value


def _directory(raw: dict, key: str, default: str) -> Path:
    path = Path(str(raw.get(key, default)))
    return path if path.is_absolute() else ROOT / path


def load_config(path: Path | None = None) -> Config:
    path = Path(path) if path else DEFAULT_CONFIG
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict) or not isinstance(cfg.get("sources"), list):
        raise ValueError(f"{path} must contain a 'sources' list")

    raw = cfg.get("settings") or {}
    if not isinstance(raw, dict):
        raise ValueError("'settings' must be a mapping")
    settings = Settings(
        days_back=_bounded(raw, "days_back", 14, 1, 365, int),
        max_items_per_source=_bounded(raw, "max_items_per_source", 40, 1, 500, int),
        request_timeout=_bounded(raw, "request_timeout", 15, 1, 120, int),
        max_response_bytes=_bounded(raw, "max_response_bytes", 5 * 1024 * 1024, 1024, 50 * 1024 * 1024, int),
        dedupe_similarity=_bounded(raw, "dedupe_similarity", 0.75, 0.0, 1.0, float),
        retention_days=_bounded(raw, "retention_days", 365, 7, 3650, int),
        data_dir=_directory(raw, "data_dir", "data"),
        output_dir=_directory(raw, "output_dir", "output"),
        log_dir=_directory(raw, "log_dir", "logs"),
    )

    keywords = []
    for kw in cfg.get("keywords") or []:
        kw = str(kw).strip()
        if kw and kw.lower() not in (k.lower() for k in keywords):
            keywords.append(kw)

    sources, seen = [], set()
    for src in cfg["sources"]:
        if not isinstance(src, dict):
            log.warning("Skipping non-mapping source entry: %r", src)
            continue
        name = str(src.get("name", "")).strip()
        url = str(src.get("url", "")).strip()
        category = str(src.get("category", "Uncategorized")).strip() or "Uncategorized"
        if not name or not url.lower().startswith(ALLOWED_SCHEMES):
            log.warning("Skipping invalid source entry: %r", src)
            continue
        if name.lower() in seen:
            log.warning("Skipping duplicate source name: %r", name)
            continue
        seen.add(name.lower())
        sources.append({"name": name[:100], "url": url, "category": category[:50]})

    return Config(settings=settings, keywords=tuple(keywords), sources=tuple(sources))
