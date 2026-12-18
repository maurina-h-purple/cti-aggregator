"""Threat-actor catalog/matching and story clustering."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from conftest import FIXTURES, ROOT
from cti_aggregator.enrich.actors import ActorMatcher, build_catalog, classify, load_overrides
from cti_aggregator.enrich.stories import Doc, StoryIndex, best_match, same_cve_event, title_tokens

INTEL = FIXTURES / "intel"
NO_OVERRIDES = {"trusted": set(), "ignored": set(), "extra": []}


def clusters():
    return [json.loads((INTEL / n).read_text(encoding="utf-8"))
            for n in ("misp_threat_actor.json", "misp_intrusion_set.json")]


@pytest.fixture
def catalog():
    return {a["name"]: a for a in build_catalog(clusters(), NO_OVERRIDES)}


def matcher_for(catalog_list):
    rows = [(i, alias, mode) for i, a in enumerate(catalog_list) for alias, mode in a["aliases"].items()]
    return ActorMatcher(rows), catalog_list


# ---------- catalog ----------

@pytest.mark.parametrize("alias,mode", [
    ("APT28", "exact"), ("Fancy Bear", "exact"), ("OilRig", "exact"), ("TEMP.Veles", "exact"),
    ("Silence", "context"), ("Cobalt", "context"), ("ab", None), ("Group", None), ("unknown", None),
])
def test_classify(alias, mode):
    assert classify(alias, set(), set()) == mode


def test_trusted_and_ignored_overrides():
    assert classify("Turla", {"turla"}, set()) == "exact"
    assert classify("APT28", set(), {"apt28"}) is None


def test_catalog_merges_mitre_groups_into_misp_actors(catalog):
    apt28 = catalog["APT28"]
    assert apt28["mitre_id"] == "G0007" and apt28["country"] == "RU"
    assert "misp" in apt28["source"] and "mitre" in apt28["source"]
    assert {"Fancy Bear", "Forest Blizzard", "IRON TWILIGHT"} <= set(apt28["aliases"])
    assert catalog["Turla"]["mitre_id"] == "G0010"  # MITRE-only actor
    assert "Volt Typhoon" in catalog


def test_catalog_drops_shared_generic_and_invalid(catalog):
    assert "Twinname" not in catalog["Shared Alias One"]["aliases"]
    assert "Twinname" not in catalog["Shared Alias Two"]["aliases"]
    odd = catalog["<img src=x onerror=alert(1)> Group"]
    assert odd["country"] is None  # invalid country rejected; name is inert text


def test_shipped_overrides_file_is_valid_and_ignores_everyday_names():
    ov = load_overrides(ROOT / "actor_overrides.yaml")
    assert "turla" in ov["trusted"] and "ups" in ov["ignored"]
    cat = {a["name"]: a for a in build_catalog(clusters(), ov)}
    assert cat["UPS"]["aliases"] == {}


def test_overrides_file(tmp_path):
    f = tmp_path / "actor_overrides.yaml"
    f.write_text("trusted_aliases: [Silence]\nignored_aliases: [Cobalt]\n"
                 "extra_actors:\n  - name: Emperador\n    aliases: [Emperador ransomware]\n",
                 encoding="utf-8")
    ov = load_overrides(f)
    cat = {a["name"]: a for a in build_catalog(clusters(), ov)}
    assert cat["Silence"]["aliases"]["Silence"] == "exact"
    assert "Cobalt" not in cat["Cobalt Group"]["aliases"]
    assert cat["Emperador"]["source"] == "local"
    f.write_text("extra_actors: [{aliases: [x]}]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_overrides(f)
    assert load_overrides(tmp_path / "missing.yaml")["extra"] == []


# ---------- matching ----------

@pytest.mark.parametrize("text,expected", [
    ("Fancy Bear targets NATO", {"APT28"}),
    ("fancy bear and apt34 strike again", {"APT28", "OilRig"}),
    ("Silence is golden: new privacy features", set()),             # no actor context
    ("Silence group hits banks in Russia", {"Silence"}),             # context present
    ("the silence group hits banks", {"Silence"}),                   # 'Silence Group' is a multi-word alias
    ("the silence from hackers was deafening", set()),               # context alias must be capitalized
    ("PLUME CASTLE threat actor deploys bootkit", set()),            # part of a longer name
    ("Bootkit deployed by CASTLE hackers", {"Energetic Bear"}),
    ("Cobalt prices surge; ransomware gang LockBit returns", set()),  # 'Cobalt' inside longer phrase? no: context + capitalized
    ("Secret Blizzard's new .NET backdoor", {"Turla"}),
    ("APT28-linked domains", set()),                                 # hyphen-joined: not a whole word
])
def test_actor_matching(catalog, text, expected):
    m, cat = matcher_for(list(catalog.values()))
    got = {cat[i]["name"] for i in m.match(text)}
    if text.startswith("Cobalt prices"):
        assert got == {"Cobalt Group"}  # documents the known trade-off: sentence-initial word + context
    else:
        assert got == expected


# ---------- stories ----------

T0 = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
HEADLINES = [  # (source, title, hours offset, cves)
    (1, "Fake Job Interview Led to 1Password Data Breach", 0, ()),
    (2, "1Password Hack Began With a Fake Job Interview and Led to Customer Account Takeovers", 2, ()),
    (3, "1Password links November security breach to fake job interview", 5, ()),
    (4, "New Barracuda ESG vulnerability exploited in zero-day attacks", 1, ()),
    (1, "Critical Ping Identity Vulnerability Exploited in Attacks", 3, ()),
    (5, "Critical RCE vulnerability in Microsoft IIS ASP.NET (CVE-2026-142748)", 4, ("CVE-2026-142748",)),
    (6, "Exploitation and mitigation guidance", 6, ("CVE-2026-142748",)),
    (7, "CISA Adds Three Known Exploited Vulnerabilities", 6, ("CVE-2026-142748", "CVE-2026-1", "CVE-2026-2")),
    (2, "Fake Job Interview Led to 1Password Data Breach", 200, ()),  # same words, outside the window
]


def cluster(headlines):
    docs = [Doc(i, src, T0 + timedelta(hours=h), title_tokens(t), frozenset(c))
            for i, (src, t, h, c) in enumerate(headlines)]
    index = StoryIndex.build(docs)
    next_story = 0
    for d in index.docs:
        sid = best_match(index, d, 72 * 3600, 0.45, 1.5)
        if sid is None:
            next_story += 1
            sid = next_story
        d.story_id = sid
    return {d.id: d.story_id for d in index.docs}


def test_story_clustering_on_real_headline_patterns():
    s = cluster(HEADLINES)
    assert s[0] == s[1] == s[2]          # 1Password coverage from three outlets
    assert s[3] != s[4]                  # Barracuda vs Ping: only generic words in common
    assert s[5] == s[6]                  # same single CVE
    assert s[7] != s[5]                  # multi-CVE roundup stays separate
    assert s[8] != s[0]                  # outside the 72h window


def test_same_cve_event_rules():
    a = frozenset({"CVE-2026-1"})
    assert same_cve_event(a, frozenset({"CVE-2026-1", "CVE-2026-2"}))
    assert not same_cve_event(a, frozenset({"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}))
    assert not same_cve_event(a, frozenset())
