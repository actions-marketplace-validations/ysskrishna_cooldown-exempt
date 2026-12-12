import json

from cooldown_exempt import render
from cooldown_exempt.analysis import analyse
from cooldown_exempt.config import load_cooldown
from cooldown_exempt.models import Dependency
from cooldown_exempt.osv import Osv
from cooldown_exempt.pypi import PyPI

from conftest import NOW, release, vuln
from test_analysis import FRESH, OLD


def make(fake):
    fake.add_vuln(vuln("GHSA-1", "certifi", fixed="2026.10.19", aliases=["CVE-1"], summary="roots 100% bad\nsecond line"), [("certifi", "2026.7.22")])
    fake.add_package("certifi", {"2026.7.22": release(OLD), "2026.10.19": release(FRESH)})
    fake.add_vuln(vuln("GHSA-2", "urllib3", fixed="2.8"), [("urllib3", "2.7")])
    fake.add_package("urllib3", {"2.7": release(OLD), "2.8": release(OLD)})
    fake.add_vuln(vuln("GHSA-3", "nofix"), [("nofix", "1")])
    fake.add_package("nofix", {"1": release(OLD)})
    cd = load_cooldown("/none", NOW, override="7 days")
    deps = [Dependency("certifi", "2026.7.22", "uv.lock", 12), Dependency("urllib3", "2.7"), Dependency("nofix", "1")]
    return analyse(deps, [], cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")


def test_snippet_and_commands(fake):
    r = make(fake)
    s = render.snippet(r)
    assert s.splitlines()[0] == "[tool.uv.exclude-newer-package]"
    assert s.splitlines()[1].startswith('certifi = "2026-12-10T02:24:16Z"  # GHSA-1: allows certifi 2026.10.19')
    assert render.snippet(r, "uv.toml").splitlines()[0] == "[exclude-newer-package]"
    assert render.commands(r) == ["uv lock --upgrade-package certifi==2026.10.19"]
    assert render.exemptions(r) == {"certifi": "2026-12-10T02:24:16Z"}


def test_requirements_mode_commands(fake):
    r = make(fake)
    r.input_kind, r.input_file = "requirements", "/x/requirements.txt"
    c = render.commands(r)[0]
    assert "--exclude-newer-package certifi=2026-12-10T02:24:16Z" in c and "--upgrade-package certifi==2026.10.19" in c and "requirements.txt" in c


def test_text_report(fake):
    t = render.text(make(fake))
    assert "BLOCKED    certifi 2026.7.22 -> 2026.10.19" in t
    assert "AVAILABLE  urllib3" in t and "NO FIX     nofix" in t
    assert "1 blocked by the cooldown, 1 fixable without an exemption, 1 with no fix released" in t
    assert "Proposed exemptions" in t and "then: uv lock --upgrade-package certifi==2026.10.19" in t


def test_text_report_when_clean(fake):
    cd = load_cooldown("/none", NOW, override="7 days")
    r = analyse([Dependency("a", "1")], [], cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")
    t = render.text(r)
    assert "no known vulnerabilities in 1 checked packages" in t and "Proposed" not in t
    assert render.snippet(r) == "" and render.commands(r) == [] and render.annotations(r) == ""


def test_json_is_complete_and_valid(fake):
    d = json.loads(render.json_text(make(fake)))
    assert d["summary"] == {"blocked": 1, "exempted": 0, "available": 1, "no-fix": 1, "unverified": 0}
    cert = next(p for p in d["packages"] if p["package"] == "certifi")
    assert cert["exemption"] == "2026-12-10T02:24:16Z" and cert["action"] == "add"
    assert cert["findings"][0]["aliases"] == ["CVE-1"] and "\n" not in cert["findings"][0]["summary"]
    assert d["exemptions"] == {"certifi": "2026-12-10T02:24:16Z"} and d["commands"] and d["snippet"]
    assert d["version"] and d["generated"] == "2026-12-13T00:00:00Z"


def test_markdown_summary(fake):
    m = render.markdown(make(fake))
    assert m.startswith("## cooldown-exempt") and "| BLOCKED | `certifi` |" in m and "```toml" in m


def test_annotations_are_escaped_and_skip_no_fix(fake):
    a = render.annotations(make(fake)).splitlines()
    assert len(a) == 2
    assert a[0].startswith("::error file=uv.lock,line=12,title=cooldown-exempt::certifi 2026.7.22 has a security fix")
    assert a[1].startswith("::warning ")
    assert render._esc("a%b\nc\rd") == "a%25b%0Ac%0Dd"


def test_sarif_structure(fake):
    s = json.loads(render.sarif(make(fake)))
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    run = s["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"GHSA-1", "GHSA-2", "GHSA-3"}
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels == {"GHSA-1": "error", "GHSA-2": "warning", "GHSA-3": "note"}
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "uv.lock" and loc["region"]["startLine"] == 12
    assert "exclude-newer-package certifi" in run["results"][0]["message"]["text"]
