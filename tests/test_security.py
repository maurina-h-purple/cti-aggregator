"""Static guards: fail the build if risky patterns creep into the code."""

import re

from conftest import ROOT

PY_FILES = [p for p in (ROOT / "cti_aggregator").rglob("*.py")] + [ROOT / "aggregator.py"]


def _source(path):
    return path.read_text(encoding="utf-8")


def test_no_dangerous_python_patterns():
    for path in PY_FILES:
        src = _source(path)
        for bad in ("verify=False", "eval(", "exec(", "yaml.load(", "pickle",
                    "shell=True", "os.system", "subprocess", "__import__"):
            assert bad not in src, f"{bad} in {path.name}"


def test_sql_is_never_built_with_string_formatting():
    """execute()/executemany() must take a literal SQL string with ? placeholders."""
    pattern = re.compile(r"\.execute(?:many)?\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format))")
    for path in PY_FILES:
        assert not pattern.search(_source(path)), f"formatted SQL in {path.name}"


def test_template_has_no_html_injection_sinks():
    tpl = _source(ROOT / "web" / "index.html")
    sink = re.compile(r"\.(innerHTML|outerHTML)\b|insertAdjacentHTML\(|document\.write|"
                      r"\beval\(|new Function\(")
    assert not sink.search(tpl)


def test_page_csp_blocks_external_loads():
    tpl = _source(ROOT / "web" / "index.html")
    assert "default-src 'none'" in tpl and "form-action 'none'" in tpl
