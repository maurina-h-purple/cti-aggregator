"""Local dashboard server: serves output/ on http://127.0.0.1:<port>/ only.

Deliberately small and strict:
  - binds to 127.0.0.1 (never all interfaces), exclusive port on Windows
  - GET/HEAD only; static files from output/ only; no directory listings,
    no dotfiles, no temp files, no path traversal
  - Host header must be 127.0.0.1:<port> or localhost:<port> (DNS-rebinding guard)
  - strict security headers (CSP: same-origin scripts/styles/fetch only)
  - files are read fully before sending, so scheduled runs can replace them
"""

from __future__ import annotations

import logging
import socket
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .enrich.sanitize import one_line

log = logging.getLogger(__name__)

TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-cache",
}
MAX_FILE = 50 * 1024 * 1024
HOST = "127.0.0.1"


class _Server(ThreadingHTTPServer):
    allow_reuse_address = False  # on Windows, reuse would let another process share the port
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def make_handler(root: Path, port: int):
    root = root.resolve()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "cti-aggregator"

        def version_string(self):  # no Python/OS version disclosure
            return self.server_version
        timeout = 30
        protocol_version = "HTTP/1.1"

        # ---- plumbing ----
        def log_message(self, fmt, *args):  # never write to stderr (pythonw has none)
            pass

        def log_request(self, code="-", size="-"):
            if isinstance(code, HTTPStatus):
                code = code.value
            if isinstance(code, int) and code >= 400:
                log.info("serve %s %s -> %s", one_line(self.command, 10),
                         one_line(self.path, 200), code)

        def _send(self, status: int, body: bytes, ctype: str, head_only: bool = False):
            self.send_response(status)
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _error(self, status: int, head_only: bool = False):
            msg = f"{status} {HTTPStatus(status).phrase}\n".encode()
            self._send(status, msg, "text/plain; charset=utf-8", head_only)

        def _resolve(self) -> Path | None:
            path = unquote(urlsplit(self.path).path)
            if "\x00" in path or "\\" in path:
                return None
            if path.endswith("/"):
                path += "index.html"
            parts = [p for p in path.split("/") if p]
            if any(p.startswith(".") or p.endswith(".tmp") for p in parts):
                return None
            target = (root.joinpath(*parts)).resolve()
            if target != root and root not in target.parents:
                return None
            if not target.is_file() or target.suffix.lower() not in TYPES:
                return None
            return target

        def _handle(self, head_only: bool):
            if self.headers.get("Host", "") not in allowed_hosts:
                return self._error(421, head_only)
            target = self._resolve()
            if target is None:
                return self._error(404, head_only)
            try:
                if target.stat().st_size > MAX_FILE:
                    return self._error(404, head_only)
                body = target.read_bytes()
            except OSError:
                return self._error(404, head_only)
            self._send(200, body, TYPES[target.suffix.lower()], head_only)

        def do_GET(self):
            self._handle(False)

        def do_HEAD(self):
            self._handle(True)

        def _not_allowed(self):
            self.send_response(405)
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

    return Handler


def make_server(root: Path, port: int) -> ThreadingHTTPServer:
    return _Server((HOST, port), make_handler(root, port))


def serve(root: Path, port: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    httpd = make_server(root, port)
    log.info("Dashboard: http://127.0.0.1:%d/dashboard.html (serving %s, local only)", port, root)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
