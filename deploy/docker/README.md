# Docker deployment (Phase 6, not current)

These files are from v1.0 and are kept for the later move to a home server.
They still reference the old single-file layout (`aggregator.py`,
`template.html`) and must be updated in Phase 6:

- copy the `cti_aggregator/` package, `web/`, `sources.yaml`, hashed `requirements.txt`
- run `python -m cti_aggregator run` on a schedule; persistent volumes for `data/` and `output/`
- nginx serves `output/` read-only; add the page's CSP as a response header
- pin base images by digest; NVD API key as a Docker secret
