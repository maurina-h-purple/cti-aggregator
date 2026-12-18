"""Small, safe HTTP helper for JSON reference data (KEV, EPSS, NVD, actor clusters).

TLS verification is always on; responses are size-capped while streaming;
conditional requests (ETag / Last-Modified) avoid re-downloading unchanged files.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import requests

from .. import __version__

USER_AGENT = f"cti-aggregator/{__version__} (+self-hosted RSS reader)"


class FetchError(Exception):
    """Download failed; message is safe to log."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class JsonResponse:
    data: object | None          # parsed JSON, or None when not modified
    not_modified: bool
    etag: str | None
    last_modified: str | None
    content_hash: str | None


def get_json(url: str, *, timeout: int, max_bytes: int, params: dict | None = None,
             headers: dict | None = None, etag: str | None = None,
             last_modified: str | None = None) -> JsonResponse:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if etag:
        req_headers["If-None-Match"] = etag
    if last_modified:
        req_headers["If-Modified-Since"] = last_modified
    req_headers.update(headers or {})
    try:
        with requests.get(url, params=params, headers=req_headers, timeout=timeout,
                          stream=True) as resp:
            if resp.status_code == 304:
                return JsonResponse(None, True, etag, last_modified, None)
            if resp.status_code != 200:
                raise FetchError(f"HTTP {resp.status_code}", resp.status_code)
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=65536):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise FetchError(f"response exceeded {max_bytes} bytes")
            new_etag = resp.headers.get("ETag")
            new_lm = resp.headers.get("Last-Modified")
    except requests.RequestException as exc:
        raise FetchError(type(exc).__name__) from None
    try:
        data = json.loads(bytes(buf).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise FetchError("response is not valid JSON") from None
    return JsonResponse(data, False, new_etag[:200] if new_etag else None,
                        new_lm[:100] if new_lm else None, hashlib.sha256(buf).hexdigest())
