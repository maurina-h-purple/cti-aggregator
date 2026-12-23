"""Load and validate sources.yaml.

The config file is trusted-but-verified: it is loaded with yaml.safe_load (no
object construction), every numeric setting is range-checked, and only
http/https source URLs are accepted. Secrets never live here: the NVD API key is kept in
Windows Credential Manager (see credentials.py).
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
    retention_days: int
    backup_keep: int
    serve_port: int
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
class Intel:
    """Threat-intel reference data and enrichment tuning (sources.yaml `intel:` block)."""

    kev_url: str
    epss_url: str
    nvd_url: str
    actor_urls: tuple
    kev_refresh_hours: int
    epss_refresh_hours: int
    actors_refresh_hours: int
    epss_kev_days: int
    nvd_max_lookups_per_run: int
    nvd_recheck_unscored_hours: int
    nvd_recheck_scored_days: int
    request_timeout: int
    max_bytes: int
    story_window_hours: int
    story_min_similarity: float
    story_min_shared_words: float
    overrides_path: Path


INTEL_DEFAULTS = {
    "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss_url": "https://api.first.org/data/v1/epss",
    "nvd_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "actor_urls": [
        "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
        "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/mitre-intrusion-set.json",
    ],
}


@dataclass(frozen=True)
class Config:
    settings: Settings
    keywords: tuple
    sources: tuple  # of dicts: name, url, category
    intel: Intel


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
        retention_days=_bounded(raw, "retention_days", 365, 7, 3650, int),
        backup_keep=_bounded(raw, "backup_keep", 3, 1, 100, int),
        serve_port=_bounded(raw, "serve_port", 8080, 1024, 65535, int),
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

    return Config(settings=settings, keywords=tuple(keywords), sources=tuple(sources),
                  intel=_load_intel(cfg.get("intel") or {}))


def _https_url(value, key: str) -> str:
    url = str(value).strip()
    if not url.lower().startswith("https://"):
        raise ValueError(f"intel.{key} must be an https:// URL, got {url!r}")
    return url


def _load_intel(raw: dict) -> Intel:
    if not isinstance(raw, dict):
        raise ValueError("'intel' must be a mapping")
    urls = raw.get("actor_urls", INTEL_DEFAULTS["actor_urls"])
    if not isinstance(urls, list):
        raise ValueError("intel.actor_urls must be a list")
    return Intel(
        kev_url=_https_url(raw.get("kev_url", INTEL_DEFAULTS["kev_url"]), "kev_url"),
        epss_url=_https_url(raw.get("epss_url", INTEL_DEFAULTS["epss_url"]), "epss_url"),
        nvd_url=_https_url(raw.get("nvd_url", INTEL_DEFAULTS["nvd_url"]), "nvd_url"),
        actor_urls=tuple(_https_url(u, "actor_urls") for u in urls),
        kev_refresh_hours=_bounded(raw, "kev_refresh_hours", 3, 1, 168, int),
        epss_refresh_hours=_bounded(raw, "epss_refresh_hours", 24, 6, 168, int),
        actors_refresh_hours=_bounded(raw, "actors_refresh_hours", 168, 24, 720, int),
        epss_kev_days=_bounded(raw, "epss_kev_days", 90, 0, 3650, int),
        nvd_max_lookups_per_run=_bounded(raw, "nvd_max_lookups_per_run", 30, 0, 500, int),
        nvd_recheck_unscored_hours=_bounded(raw, "nvd_recheck_unscored_hours", 24, 1, 720, int),
        nvd_recheck_scored_days=_bounded(raw, "nvd_recheck_scored_days", 30, 1, 365, int),
        request_timeout=_bounded(raw, "request_timeout", 30, 5, 120, int),
        max_bytes=_bounded(raw, "max_bytes", 25 * 1024 * 1024, 1024 * 1024, 100 * 1024 * 1024, int),
        story_window_hours=_bounded(raw, "story_window_hours", 72, 1, 720, int),
        story_min_similarity=_bounded(raw, "story_min_similarity", 0.45, 0.0, 1.0, float),
        story_min_shared_words=_bounded(raw, "story_min_shared_words", 1.5, 0.0, 10.0, float),
        overrides_path=_directory(raw, "overrides_file", "actor_overrides.yaml"),
    )
