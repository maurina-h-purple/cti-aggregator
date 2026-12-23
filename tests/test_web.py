"""Phase 4: rendered output, the local server, and static checks on the pages."""

import http.client
import json
import re
import socket
import threading
import time

import pytest

from conftest import ROOT
from cti_aggregator import serve as srv
from cti_aggregator.render import static
from cti_aggregator.store import db

WEB = ROOT / "web"
PAGES = [WEB / "index.html", WEB / "dashboard.html"]
SCRIPTS = sorted((WEB / "assets").glob("*.js"))


# ---------- pages: no inline code, strict CSP, no HTML injection sinks ----------

@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_pages_have_no_inline_script_or_style(page):
    html = page.read_text(encoding="utf-8")
    for tag in re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.S):
        assert tag.strip() == "", "inline script content"
    assert all('src="assets/' in t for t in re.findall(r"<script\b[^>]*>", html))
    assert "<style" not in html and " style=" not in html
    assert not re.search(r"\son[a-z]+\s*=", html), "inline event handler"
    assert "script-src 'self'" in html and "unsafe-inline" not in html and "default-src 'none'" in html


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_scripts_have_no_injection_sinks(script):
    js = script.read_text(encoding="utf-8")
    sink = re.compile(r"\.(innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write|\beval\(|"
                      r"new Function\(|setAttribute\(\s*[\"']style|setAttribute\(\s*[\"']on")
    assert not sink.search(js)
    allowed = ("http://127.0.0.1:8080/", '"http:"', "http://www.w3.org/2000/svg")
    for a in allowed:
        js = js.replace(a, "")
    assert "http://" not in js  # no plain-HTTP resources


# ---------- rendered output ----------

def test_render_writes_api_files_and_copies_pages(tmp_path, make_config):
    cfg = make_config()
    conn = db.connect(cfg.settings.db_path)
    db.migrate(conn)
    out = cfg.settings.output_dir
    out.mkdir(parents=True)
    (out / "data.json").write_text("{}")  # legacy file from Phase 2
    static.render_site(conn, cfg)
    conn.close()
    api = out / "api" / "v1"
    expected = {"meta.json", "stories/latest.json", "sources/health.json"}
    for w in static.WINDOWS:
        expected |= {f"kpis/{w}d.json", f"volume/daily-{w}d.json", f"cves/critical-{w}d.json",
                     f"cves/kev-new-{w}d.json", f"actors/top-{w}d.json", f"watchlist/hits-{w}d.json"}
    expected |= {f"trends/terms-{w}d.json" for w in static.TREND_WINDOWS}
    written = {p.relative_to(api).as_posix() for p in api.rglob("*.json")}
    assert written == expected
    for p in api.rglob("*.json"):
        json.loads(p.read_text(encoding="utf-8"))
    meta = json.loads((api / "meta.json").read_text(encoding="utf-8"))
    assert "NVD API but is not endorsed" in meta["attribution"]
    assert (out / "assets" / "dashboard.js").read_bytes() == (WEB / "assets" / "dashboard.js").read_bytes()
    assert not (out / "data.json").exists()
    assert not list(out.rglob("*.tmp"))
    # meta.json is written last, so its build marker is the newest file
    assert (api / "meta.json").stat().st_mtime_ns >= max(p.stat().st_mtime_ns for p in api.rglob("*.json"))


def test_atomic_write_retries_when_target_is_briefly_locked(tmp_path, monkeypatch):
    target = tmp_path / "x.json"
    calls = {"n": 0}
    real = static.os.replace

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("in use")
        return real(src, dst)

    monkeypatch.setattr(static.os, "replace", flaky)
    monkeypatch.setattr(static.time, "sleep", lambda s: None)
    static._atomic_write(target, b"ok")
    assert target.read_bytes() == b"ok" and calls["n"] == 3


# ---------- the local server ----------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(tmp_path):
    root = tmp_path / "out"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<p>feed</p>")
    (root / "assets" / "app.js").write_text("console.log(1)")
    (root / "api").mkdir()
    (root / "api" / "x.json").write_text('{"ok": true}')
    (root / ".secret.json").write_text("{}")
    (root / "half.json.tmp").write_text("{}")
    (root / "notes.txt").write_text("text")
    (tmp_path / "outside.json").write_text('{"leak": true}')
    port = _free_port()
    httpd = srv.make_server(root, port)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield port
    httpd.shutdown()
    httpd.server_close()


def request(port, path, method="GET", host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    c.putheader("Host", host or f"127.0.0.1:{port}")
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    c.close()
    return r, body


def test_serves_files_with_security_headers(server):
    r, body = request(server, "/")
    assert r.status == 200 and body == b"<p>feed</p>"
    assert r.getheader("Content-Type").startswith("text/html")
    for h in ("Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"):
        assert r.getheader(h)
    assert "frame-ancestors 'none'" in r.getheader("Content-Security-Policy")
    assert r.getheader("Server") == "cti-aggregator"
    r, _ = request(server, "/assets/app.js")
    assert r.getheader("Content-Type").startswith("text/javascript")  # never Windows-registry guessed
    r, _ = request(server, "/api/x.json")
    assert r.getheader("Content-Type") == "application/json"
    r, body = request(server, "/", method="HEAD")
    assert r.status == 200 and body == b""


@pytest.mark.parametrize("path", [
    "/../outside.json", "/%2e%2e/outside.json", "/api/../../outside.json", "/.secret.json",
    "/half.json.tmp", "/notes.txt", "/api/", "/missing.html", "/assets/..%5c..%5coutside.json",
    "/%00index.html",
])
def test_refuses_traversal_hidden_temp_unknown_and_listings(server, path):
    r, body = request(server, path)
    assert r.status == 404 and b"leak" not in body


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "localhost:1", "attacker.com:8080"])
def test_rejects_unexpected_host_header(server, host):
    r, _ = request(server, "/", host=host)
    assert r.status == 421


def test_localhost_host_header_allowed_and_only_get_head(server):
    r, _ = request(server, "/", host=f"localhost:{server}")
    assert r.status == 200
    for method in ("POST", "PUT", "DELETE", "OPTIONS"):
        r, _ = request(server, "/", method=method)
        assert r.status == 405 and r.getheader("Allow") == "GET, HEAD"


def test_binds_to_loopback_only(tmp_path):
    httpd = srv.make_server(tmp_path, _free_port())
    try:
        assert httpd.server_address[0] == "127.0.0.1"
        assert httpd.allow_reuse_address is False
    finally:
        httpd.server_close()


def test_port_in_use_is_reported(server, make_config, monkeypatch, caplog):
    from cti_aggregator import cli
    cfg = make_config(serve_port=server)
    out = cfg.settings.output_dir / "api" / "v1"
    out.mkdir(parents=True)
    (out / "meta.json").write_text("{}")
    assert cli.cmd_serve(cfg) == 1
    assert "already running" in caplog.text
