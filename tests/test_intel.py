"""Parsing and validation of threat-intel reference data (KEV, EPSS, NVD), HTTP helper, credentials."""

import json

import pytest

from conftest import FIXTURES
from cti_aggregator import credentials
from cti_aggregator.enrich.cves import extract_cves, valid_cve
from cti_aggregator.fetch import epss, http, kev, nvd

INTEL = FIXTURES / "intel"


def load(name):
    return json.loads((INTEL / name).read_text(encoding="utf-8"))


# ---------- CVE IDs ----------

def test_extract_cves_normalizes_and_dedupes():
    text = "Patch cve-2026-1234 now; CVE\u20112026\u2011151754 too. Again CVE-2026-1234. Not CVE-26-1 or XCVE-2026-9999x"
    assert extract_cves(text) == ["CVE-2026-1234", "CVE-2026-151754"]


@pytest.mark.parametrize("value,ok", [("CVE-2026-1234", True), ("CVE-2026-1234567", True),
                                      ("CVE-2026-123", False), ("cve-2026-1234", False),
                                      ("CVE-2026-1234; DROP", False), (None, False), (123, False)])
def test_valid_cve(value, ok):
    assert valid_cve(value) is ok


# ---------- KEV ----------

def test_parse_kev_keeps_valid_entries_only():
    entries = {e["cve_id"]: e for e in kev.parse_kev(load("kev.json"))}
    assert set(entries) == {"CVE-2026-1111", "CVE-2017-10271", "CVE-2026-151754"}
    acme = entries["CVE-2026-1111"]
    assert acme["ransomware"] == 1 and acme["due_date"] == "2027-01-05" and acme["vendor"] == "Acme"
    assert entries["CVE-2017-10271"]["ransomware"] == 0
    odd = entries["CVE-2026-151754"]
    assert odd["product"] is None  # wrong type dropped
    assert odd["vendor"] == "<script>alert(1)</script>"  # stored as inert text; page uses textContent


@pytest.mark.parametrize("doc", [None, [], {"vulnerabilities": "nope"}, "string"])
def test_parse_kev_rejects_unexpected_format(doc):
    with pytest.raises(ValueError):
        kev.parse_kev(doc)


# ---------- EPSS ----------

def test_parse_epss_converts_and_validates():
    doc = {"status": "OK", "data": [
        {"cve": "CVE-2026-1111", "epss": "0.972240000", "percentile": "0.998", "date": "2026-12-18"},
        {"cve": "CVE-2026-2222", "epss": "1.5", "percentile": "0.5", "date": "2026-12-18"},
        {"cve": "CVE-2026-3333", "epss": "abc", "percentile": "0.5"},
        {"cve": "bogus", "epss": "0.1", "percentile": "0.1"},
        {"cve": "CVE-2026-4444", "epss": "0.1", "percentile": "0.2", "date": "<b>"},
    ]}
    out = epss.parse_epss(doc)
    assert out == {"CVE-2026-1111": (0.97224, 0.998, "2026-12-18"), "CVE-2026-4444": (0.1, 0.2, None)}


def test_epss_batches_respect_api_length_limit():
    ids = [f"CVE-2026-{100000 + i}" for i in range(400)]
    batches = epss.batches(ids)
    assert sum(len(b) for b in batches) == 400
    assert all(len(",".join(b)) <= epss.MAX_PARAM_CHARS for b in batches)


# ---------- NVD ----------

def test_parse_nvd_prefers_newest_version_and_primary_score():
    rec = nvd.parse_nvd(load("nvd_cve.json"), "CVE-2026-1111")
    assert rec["cvss_score"] == 9.8 and rec["cvss_severity"] == "CRITICAL"
    assert rec["cvss_version"] == "3.1" and rec["cvss_type"] == "Primary"
    assert rec["cwe"] == "CWE-78"  # NVD-CWE-noinfo skipped
    assert rec["description"].startswith("Acme Gateway")
    assert rec["status"] == "Analyzed" and rec["published"] == "2026-12-10T17:15:23Z"


def test_parse_nvd_v2_severity_and_bad_scores():
    doc = {"vulnerabilities": [{"cve": {"id": "CVE-2010-0001", "metrics": {
        "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 99}}],
        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 7.5}, "baseSeverity": "HIGH"}]}}}]}
    rec = nvd.parse_nvd(doc, "CVE-2010-0001")
    assert (rec["cvss_score"], rec["cvss_severity"], rec["cvss_version"]) == (7.5, "HIGH", "2.0")


def test_parse_nvd_unknown_cve_and_bad_format():
    assert nvd.parse_nvd({"vulnerabilities": []}, "CVE-2026-1111") is None
    with pytest.raises(ValueError):
        nvd.parse_nvd({"unexpected": True}, "CVE-2026-1111")


# ---------- HTTP helper ----------

class _Resp:
    def __init__(self, status=200, chunks=(b"{}",), headers=None):
        self.status_code, self._chunks, self.headers = status, chunks, headers or {}
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def iter_content(self, chunk_size):
        yield from self._chunks


def test_get_json_size_cap_status_and_bad_json(monkeypatch):
    seen = {}
    def fake(url, **kw):
        seen.update(kw)
        return _Resp(chunks=[b"x" * 600, b"x" * 600])
    monkeypatch.setattr(http.requests, "get", fake)
    with pytest.raises(http.FetchError, match="exceeded"):
        http.get_json("https://e.example", timeout=5, max_bytes=1000)
    assert seen.get("verify", True) is True and seen["timeout"] == 5

    monkeypatch.setattr(http.requests, "get", lambda url, **kw: _Resp(status=503))
    with pytest.raises(http.FetchError) as err:
        http.get_json("https://e.example", timeout=5, max_bytes=1000)
    assert err.value.status == 503

    monkeypatch.setattr(http.requests, "get", lambda url, **kw: _Resp(chunks=[b"<html>"]))
    with pytest.raises(http.FetchError, match="not valid JSON"):
        http.get_json("https://e.example", timeout=5, max_bytes=1000)


def test_get_json_conditional_request(monkeypatch):
    seen = {}
    def fake(url, headers=None, **kw):
        seen.update(headers)
        return _Resp(status=304)
    monkeypatch.setattr(http.requests, "get", fake)
    resp = http.get_json("https://e.example", timeout=5, max_bytes=1000, etag='"abc"')
    assert resp.not_modified and seen["If-None-Match"] == '"abc"'


def test_get_json_errors_do_not_leak_urls_or_params(monkeypatch):
    def boom(url, **kw):
        raise http.requests.ConnectionError(f"failed for {url}?secret=1")
    monkeypatch.setattr(http.requests, "get", boom)
    with pytest.raises(http.FetchError) as err:
        http.get_json("https://e.example/x?secret=1", timeout=5, max_bytes=1000)
    assert str(err.value) == "ConnectionError"


# ---------- credentials ----------

KEY = "12345678-1234-1234-1234-123456789abc"


@pytest.fixture
def real_get_key(monkeypatch):
    """Undo the conftest stub, but keep the OS keyring out of it."""
    import importlib
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda *a: None)
    return importlib.reload(credentials).get_nvd_key


def test_key_from_file_env_and_validation(real_get_key, tmp_path, monkeypatch):
    f = tmp_path / "nvd_key"
    f.write_text(KEY + "\n")
    monkeypatch.setenv("NVD_API_KEY_FILE", str(f))
    assert real_get_key() == KEY
    monkeypatch.delenv("NVD_API_KEY_FILE")
    monkeypatch.setenv("NVD_API_KEY", "bad key; rm -rf")
    assert real_get_key() is None
    monkeypatch.setenv("NVD_API_KEY", KEY)
    assert real_get_key() == KEY
    monkeypatch.delenv("NVD_API_KEY")
    assert real_get_key() is None


def test_set_key_rejects_garbage_and_redact():
    with pytest.raises(ValueError):
        credentials.set_nvd_key("not a key")
    assert credentials.redact(f"error with {KEY} inside", KEY) == "error with *** inside"
