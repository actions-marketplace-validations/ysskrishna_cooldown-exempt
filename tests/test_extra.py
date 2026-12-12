import io
import json

from cooldown_exempt import render
from cooldown_exempt.analysis import Options, analyse
from cooldown_exempt.cli import run
from cooldown_exempt.config import load_cooldown
from cooldown_exempt.errors import NetworkError
from cooldown_exempt.models import Dependency, Skipped
from cooldown_exempt.osv import Osv
from cooldown_exempt.pypi import PyPI

from conftest import NOW, NOW_ISO, certifi_world, release, vuln

FRESH = "2026-12-10T02:24:15Z"


def test_residual_check_failure_is_a_note_not_a_crash(fake):
    certifi_world(fake, fix_uploaded=FRESH)
    calls = {"n": 0}
    orig = fake.post_json

    def flaky(url, body):
        calls["n"] += 1
        if calls["n"] == 2:                      # the second querybatch is the one about the proposed versions
            raise NetworkError("HTTP 503")
        return orig(url, body)
    fake.post_json = flaky
    cd = load_cooldown("/none", NOW, override="7 days")
    r = analyse([Dependency("certifi", "2026.7.22")], [], cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")
    assert r.blocked and any("could not check whether the proposed versions" in n for n in r.notes)


def test_text_report_mentions_stale_unbounded_skipped_and_errors(fake, tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\nold = "2026-01-01T00:00:00Z"\nopen = false\n')
    fake.add_vuln(vuln("A", "ghost", fixed="2"), [("ghost", "1")])
    cd = load_cooldown(tmp_path, NOW)
    skipped = [Skipped("a", "source is git, not a registry"), Skipped("b", "source is git, not a registry")]
    r = analyse([Dependency("ghost", "1")], skipped, cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")
    t = render.text(r)
    assert "stale exemption: old" in t and "open = false" in t and "error: ghost" in t and "skipped 2 (source is git" in t
    assert "1 could not be verified" in t


def test_cli_ignore_prerelease_and_target_check_flags(project, fake):
    fake.add_vuln(vuln("GHSA-6q48-6c7w-9gw2", "certifi", fixed="2026.10.19rc1", aliases=["CVE-2026-1"]), [("certifi", "2026.7.22")])
    fake.add_package("certifi", {"2026.7.22": release("2026-01-01T00:00:00Z"), "2026.10.19rc1": release(FRESH)})

    def go(*extra):
        out, err = io.StringIO(), io.StringIO()
        code = run([str(project), "--now", NOW_ISO, "--format", "json", *extra], client=fake, stdout=out, stderr=err)
        return code, json.loads(out.getvalue())

    code, d = go()
    assert code == 0 and d["summary"]["no-fix"] == 1                     # pre-release only: nothing to propose
    code, d = go("--allow-prereleases")
    assert code == 1 and d["packages"][0]["target_version"] == "2026.10.19rc1"
    code, d = go("--ignore", "cve-2026-1")
    assert code == 0 and d["packages"] == []
    before = len([c for c in fake.calls if c[0] == "POST"])
    go("--allow-prereleases", "--no-target-check")
    assert len([c for c in fake.calls if c[0] == "POST"]) == before + 1  # one querybatch, not two


def test_unverified_findings_do_not_crash_renderers(fake):
    fake.add_vuln(vuln("A", "ghost", fixed="2"), [("ghost", "1")])
    cd = load_cooldown("/none", NOW, override="7 days")
    r = analyse([Dependency("ghost", "1")], [], cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")
    for f in (render.text, render.json_text, render.markdown):
        assert "ghost" in f(r)
    assert json.loads(render.sarif(r))["runs"][0]["results"] == []
    assert "::warning" in render.annotations(r)
