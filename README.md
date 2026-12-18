# CTI Aggregator

Self-hosted cybersecurity news and threat-intel aggregator. It pulls ~20
curated RSS/Atom feeds, stores everything in a local SQLite database (one year
of history), groups same-event coverage from different outlets into stories,
extracts CVEs and enriches them with CVSS (NVD), CISA KEV status and EPSS
scores, recognizes threat-actor names (MISP galaxy incl. MITRE ATT&CK groups),
flags watchlist keywords, and generates a static HTML page with search and
filtering. Nothing on the web side touches the database, so there is no
server-side app to attack.

*This product uses the NVD API but is not endorsed or certified by the NVD.*

Roadmap and decisions: see `claude/plan-option-b.md` and
`claude/progress-log.md` in the claude.ai project. **Current phase: 2 done**
(threat-intel enrichment). Next: Phase 3/4 (analytics + dashboard page).

## Setup (Windows laptop)

From PowerShell in `D:\Claude\Projects\OSINT Aggregator`:

```powershell
py -3.12 -m venv .venv          # once; skip if .venv already exists
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest
```

## Usage

```powershell
.\.venv\Scripts\python.exe -m cti_aggregator run            # fetch feeds + intel -> enrich -> prune -> render
.\.venv\Scripts\python.exe -m cti_aggregator intel          # refresh KEV/EPSS/NVD/actor data now
.\.venv\Scripts\python.exe -m cti_aggregator rebuild        # re-render from the database, no network
.\.venv\Scripts\python.exe -m cti_aggregator stats          # counts, top CVEs/actors, intel source status
.\.venv\Scripts\python.exe -m cti_aggregator retag          # recompute watchlist hits for all history
.\.venv\Scripts\python.exe -m cti_aggregator reprocess      # redo CVE/actor extraction + story grouping
.\.venv\Scripts\python.exe -m cti_aggregator prune          # delete data older than retention_days
.\.venv\Scripts\python.exe -m cti_aggregator backup         # online backup to data\backups (7 daily + 4 weekly)
.\.venv\Scripts\python.exe -m cti_aggregator set-nvd-key    # store the NVD API key (prompted, hidden)
.\.venv\Scripts\python.exe -m cti_aggregator clear-nvd-key  # remove it
```

### NVD API key

Optional but recommended (10x higher rate limit). Request a free key at
https://nvd.nist.gov/developers/request-an-api-key, then run `set-nvd-key`
and paste it at the hidden prompt. It is stored in Windows Credential Manager
(generic credential `nvd-api-key@cti-aggregator`), never in a file, the
database, or the logs. `stats` shows `nvd_api_key_configured: true` once set.

### Threat-intel sources and refresh intervals

| Data | Source | Refresh |
|---|---|---|
| Known Exploited Vulnerabilities | CISA KEV JSON feed | every 3 h (conditional download) |
| Exploit probability | FIRST EPSS API | daily, for CVEs in the news + KEV entries from the last 90 days |
| CVSS, CWE, description | NVD CVE API 2.0 | up to 30 lookups per run; unscored CVEs retried daily |
| Threat actors | MISP galaxy `threat-actor` + `mitre-intrusion-set` clusters | weekly, or immediately when `actor_overrides.yaml` changes |

If any of these services is down, the news run still completes; the error is
recorded and shown by `stats`.

### Tuning actor matching

`actor_overrides.yaml` lets you trust single-word names (match without
context), ignore aliases that cause false matches, and add actors the MISP
catalogs don't have yet (e.g. new ransomware gangs).

Open `output\index.html` in a browser. `python aggregator.py` still works and
is the same as `run`. Add `-v` for debug logging.

Each run adds new articles to the database; already-seen URLs (including
tracking-parameter variants) are ignored, so history builds up over time.
Changing the watchlist automatically re-tags all stored articles on the next run.

## Folder layout

| Path | Purpose |
|---|---|
| `cti_aggregator/` | The application package (see below) |
| `web/index.html` | Page template; data is embedded at build time |
| `sources.yaml` | Feeds, watchlist keywords, settings, intel tuning |
| `actor_overrides.yaml` | Trusted / ignored actor aliases, extra actors |
| `data/cache/` | Cached actor catalogs (for rebuilding after an overrides edit) |
| `data/cti.db` | SQLite database (created on first run; not in git) |
| `data/backups/` | Database backups |
| `output/` | Generated site: `index.html`, `data.json` |
| `logs/cti.log` | Rotating run log (1 MB x 5) |
| `tests/` | pytest suite, incl. a deliberately hostile fixture feed |
| `deploy/docker/` | v1.0 Docker files, to be updated in Phase 6 (home server) |
| `legacy/` | Old mockup and config backup, reference only |

### Package structure (fetch -> store -> enrich -> analyze -> render)

| Module | Role |
|---|---|
| `config.py` | Loads `sources.yaml` with `safe_load`, range-checks every setting, http/https-only sources |
| `fetch/feeds.py` | HTTP fetch (timeout, size cap, OS trust store) and feed parsing |
| `enrich/sanitize.py` | HTML stripping, URL cleaning, log-safe strings |
| `enrich/keywords.py` | Watchlist matching |
| `enrich/cves.py` | CVE ID extraction/validation |
| `enrich/actors.py` | Actor catalog building (MISP + MITRE) and alias matching |
| `enrich/stories.py` | Story grouping: shared CVE, or IDF-weighted headline similarity |
| `fetch/http.py` | Safe JSON download helper (size cap, conditional requests) |
| `fetch/kev.py`, `epss.py`, `nvd.py`, `actors.py` | Threat-intel reference data |
| `credentials.py` | NVD API key via Windows Credential Manager / env / Docker secret |
| `store/intel.py` | Database operations for CVEs, actors, refresh bookkeeping |
| `store/db.py` | Connections (WAL, foreign keys), transactions, migrations |
| `store/migrations/` | Numbered SQL schema migrations |
| `store/repo.py` | All database writes: sources, runs, articles, keywords, prune, backup |
| `analytics/queries.py` | All reads. Every dashboard number will come from here (future API) |
| `render/static.py` | Builds `output/` atomically from the database |
| `cli.py` | Commands |

## Configuration (`sources.yaml`)

- `sources`: name / feed URL / category. Removing a source disables it; its
  stored articles are kept.
- `keywords`: watchlist terms (case-insensitive, whole word/phrase).
- `settings`: `days_back` (fetch + display window), `retention_days` (365),
  timeouts, size caps, folder locations (relative to the project folder).

## Dependencies

- `requirements.in` / `requirements-dev.in`: direct dependencies (edit these).
- `requirements.txt` / `requirements-dev.txt`: full lock files with SHA-256
  hashes, valid for both Windows and Linux (platform markers), generated with
  `uv pip compile --universal --python-version 3.10 --generate-hashes`.
- Monthly: `pip-audit --disable-pip -r requirements.txt -r requirements-dev.txt`.

## Security notes

Feed content is treated as hostile input throughout:

- All HTML is stripped server-side; the page renders feed text via
  `textContent` only, never `innerHTML`. Embedded JSON escapes `<`.
- Strict CSP on the page (no external loads, no forms, no framing) plus
  `no-referrer`; links use `rel="noopener noreferrer"` and an http/https allowlist.
- Fetcher: TLS verification always on, with roots from the Windows certificate
  store (`truststore`) so corporate TLS inspection works without disabling it;
  per-feed timeout; 5 MB response cap; hash-pinned dependencies.
- Database: every SQL statement is parameterized (a test enforces this);
  migrations are transactional; writes are grouped in transactions.
- External error text is collapsed to one line before logging (no log forging);
  download errors report only the exception type, never URLs or headers.
- Threat-intel data (KEV, EPSS, NVD, MISP) is untrusted input too: every field
  is type-checked, CVE IDs and dates are pattern-validated, strings are
  length-capped, and responses are size-capped (25 MB).
- NVD API key: OS credential store only, sent only in the `apiKey` header to
  the NVD, redacted from any error text; tests verify it never reaches logs or
  the database.
- Static-guard tests fail if risky patterns appear (`verify=False`, `eval`,
  `yaml.load`, `subprocess`, formatted SQL, HTML injection sinks).

## Hosting

Currently runs locally on the Windows work laptop (scheduling via Task
Scheduler comes in Phase 5). A later move to a home server reuses the same
database file; see `deploy/docker/README.md`.
