# OSINT Aggregator

Self-hosted cybersecurity news aggregator. A Python fetcher pulls ~20 curated
RSS/Atom feeds, deduplicates cross-source coverage, flags watchlist keywords,
and generates a single static HTML page with search, category, and source
filtering — no database, no server-side app to attack.

## Quick start (local)

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python aggregator.py
```

Open `output/index.html` in a browser. Re-run to refresh.

## Configuration — `sources.yaml`

- `sources`: name / feed URL / category. Add or remove freely.
- `keywords`: watchlist terms (case-insensitive). Matching articles are flagged
  as alerts with an "alerts only" toggle in the UI. Add your vendors/products.
- `settings`: lookback window, timeouts, size caps, dedupe threshold.

Feed URLs occasionally move — failures are logged and shown under
"Source status" on the page without breaking the run.

## Hosting recommendation

Start local, then graduate when you want it always-on:

1. **Local first** (now): run `python aggregator.py` manually or via Task
   Scheduler/cron. Zero infrastructure.
2. **Home server / NAS** (recommended next step): `docker compose up -d`.
   The fetcher refreshes every 30 min; nginx serves the page on
   `http://127.0.0.1:8080`. Bound to localhost by default — edit the `ports`
   line to expose on your LAN, and put it behind a reverse proxy with auth
   (e.g., Caddy + basic auth, or Tailscale) if exposing beyond your LAN.
3. **VPS**: same compose file. Never expose port 8080 directly to the
   internet without TLS + authentication in front.

### Cron (without Docker)

```cron
*/30 * * * * cd /opt/osint-aggregator && .venv/bin/python aggregator.py >> fetch.log 2>&1
```

### systemd timer (without Docker)

`/etc/systemd/system/osint-aggregator.service`:

```ini
[Unit]
Description=OSINT aggregator fetch

[Service]
Type=oneshot
User=osint
WorkingDirectory=/opt/osint-aggregator
ExecStart=/opt/osint-aggregator/.venv/bin/python aggregator.py
# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/osint-aggregator/output
PrivateTmp=true
```

`/etc/systemd/system/osint-aggregator.timer`:

```ini
[Unit]
Description=Run OSINT aggregator every 30 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=30min

[Install]
WantedBy=timers.target
```

Then: `systemctl enable --now osint-aggregator.timer`

## Security notes

Feed content is treated as hostile input throughout:

- All HTML is stripped server-side; the page renders feed text via
  `textContent` only — never `innerHTML`.
- Strict CSP on the page (no external loads, no forms, no framing) plus
  `no-referrer`; outbound links use `rel="noopener noreferrer"` and a
  scheme allowlist (http/https only, config and entries alike).
- Fetcher: TLS verification always on, per-feed timeout, 5 MB response cap,
  pinned dependencies, `yaml.safe_load`, no dynamic code execution.
- Docker: non-root user, read-only filesystem, all capabilities dropped,
  `no-new-privileges`; web port bound to localhost by default.

Keep dependencies updated: `pip list --outdated` or enable Dependabot if you
put this in a Git repo.

## Files

| File | Purpose |
|---|---|
| `aggregator.py` | Fetch, sanitize, dedupe, tag keywords, render |
| `sources.yaml` | Feeds, categories, watchlist, settings |
| `template.html` | UI template (data is embedded at build time) |
| `output/index.html` | Generated page — the deliverable |
| `output/data.json` | Same data as JSON, for any other tooling |
| `Dockerfile`, `docker-compose.yml`, `nginx.conf` | Containerized deployment |
