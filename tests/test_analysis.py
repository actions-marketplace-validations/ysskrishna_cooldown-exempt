import datetime as dt

import pytest

from cooldown_exempt.analysis import Options, affected_intervals, analyse, fix_event_for
from cooldown_exempt.config import load_cooldown
from cooldown_exempt.errors import NetworkError
from cooldown_exempt.models import Dependency
from cooldown_exempt.osv import Osv
from cooldown_exempt.pypi import PyPI
from packaging.version import Version

from conftest import NOW, release, vuln

UTC = dt.timezone.utc
FRESH = "2026-12-10T02:24:15.072385Z"     # inside a 7 day window ending at NOW
OLD = "2026-10-20T02:24:15Z"              # outside it


def run(fake, deps, cooldown="7 days", tmp_path=None, toml="", options=None, now=NOW):
    d = tmp_path
    if toml and d is not None:
        (d / "pyproject.toml").write_text(toml)
    cd = load_cooldown(d or "/nonexistent-dir", now, override=cooldown if not toml else None)
    deps = [Dependency(n, v) for n, v in deps]
    return analyse(deps, [], cd, Osv(fake), PyPI(fake), now, "uv.lock", "uv.lock", options)


def world(fake, fix_uploaded=FRESH, name="certifi", locked="2026.7.22", fixed="2026.10.19", vid=None, **kw):
    fake.add_vuln(vuln(vid or "GHSA-%s" % ("1" if name == "certifi" else "9"), name, fixed=fixed, **kw), [(name, locked)])
    fake.add_package(name, {locked: release("2026-07-22T10:00:00Z"), fixed: release(fix_uploaded)})
    return fake


def only(report):
    assert len(report.packages) == 1, report.packages
    return report.packages[0]


def test_fix_inside_the_window_is_blocked_and_gets_a_scoped_timestamp(fake):
    p = only(run(world(fake), [("certifi", "2026.7.22")]))
    assert p.status == "blocked" and p.action == "add"
    assert p.target_version == "2026.10.19"
    assert p.exemption_value == "2026-12-10T02:24:16Z"          # one second after the upload, microseconds rounded up
    assert p.effective_cutoff == NOW - dt.timedelta(days=7)


def test_fix_outside_the_window_needs_no_exemption(fake):
    p = only(run(world(fake, fix_uploaded=OLD), [("certifi", "2026.7.22")]))
    assert p.status == "available" and p.exemption_value is None and p.action is None


def test_boundary_upload_exactly_at_the_cutoff_is_visible(fake):
    cutoff = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert only(run(world(fake, fix_uploaded=cutoff), [("certifi", "2026.7.22")])).status == "available"
    assert only(run(world(type(fake)(), fix_uploaded="2026-12-06T00:00:01Z"), [("certifi", "2026.7.22")])).status == "blocked"


def test_zero_vulnerabilities(fake):
    fake.add_package("certifi", {"1": release(OLD)})
    r = run(fake, [("certifi", "1")])
    assert r.packages == [] and r.checked == 1 and not r.errors
    assert not any("/pypi/" in c[1] for c in fake.calls)         # PyPI is only asked about vulnerable packages


def test_empty_dependency_list_makes_no_requests(fake):
    r = run(fake, [])
    assert r.packages == [] and fake.calls == []


def test_no_cooldown_configured_means_no_network(fake, tmp_path):
    cd = load_cooldown(tmp_path, NOW)
    r = analyse([Dependency("certifi", "1")], [], cd, Osv(fake), PyPI(fake), NOW, "uv.lock", "uv.lock")
    assert not r.cooldown_configured and fake.calls == [] and "Nothing to exempt" in r.notes[0]


def test_existing_timestamp_exemption_already_covers_the_fix(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = "2026-12-10T02:24:16Z"\n'
    p = only(run(world(fake), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml))
    assert p.status == "exempted" and p.exemption_value is None and p.existing == "2026-12-10T02:24:16Z"


def test_existing_exemption_that_is_one_second_too_early_is_updated(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = "2026-12-10T02:24:15Z"\n'
    p = only(run(world(fake), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml))
    assert p.status == "blocked" and p.action == "update" and p.exemption_value == "2026-12-10T02:24:16Z"


def test_exemption_for_an_older_release_does_not_cover_a_newer_fix(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = "2026-11-01T00:00:00Z"\n'
    p = only(run(world(fake), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml))
    assert p.status == "blocked" and p.action == "update"


def test_package_exempted_with_false_is_reported_but_never_proposed(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = false\n'
    r = run(world(fake), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml)
    p = only(r)
    assert p.status == "exempted" and p.existing == "false" and r.unbounded == ["certifi"]
    assert any("cooldown is off" in w for w in p.warnings)


def test_per_package_relative_exemption(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = "1 day"\n'
    assert only(run(world(fake), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml)).status == "exempted"   # 1 day < 3 days old
    assert only(run(world(type(fake)(), fix_uploaded="2026-12-12T12:00:00Z"), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml)).status == "blocked"
    # a LONGER per-package span is stricter than the global one and hides a fix the global cooldown would allow
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\ncertifi = "30 days"\n'
    p = only(run(world(type(fake)(), fix_uploaded="2026-12-03T00:00:00Z"), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml))
    assert p.status == "blocked" and p.action == "update"


def test_absolute_cooldown(fake, tmp_path):
    toml = '[tool.uv]\nexclude-newer = "2026-12-01T00:00:00Z"\n'
    assert only(run(world(fake, fix_uploaded="2026-12-02T00:00:00Z"), [("certifi", "2026.7.22")], tmp_path=tmp_path, toml=toml)).status == "blocked"


def test_package_name_normalisation(fake, tmp_path):
    world(fake, name="django-rest-framework", locked="1.0", fixed="1.1")
    toml = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\n"Django_Rest.Framework" = "2026-12-10T02:24:16Z"\n'
    p = only(run(fake, [("Django_Rest.Framework", "1.0")], tmp_path=tmp_path, toml=toml))
    assert p.status == "exempted" and p.package == "django-rest-framework"


# ---- which version is the fix -------------------------------------------------
def test_prerelease_fix_is_skipped_unless_allowed(fake):
    fake.add_vuln(vuln("A", "x", fixed="2.0rc1"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "2.0rc1": release(FRESH), "2.0": release("2026-12-12T00:00:00Z")})
    p = only(run(fake, [("x", "1.0")]))
    assert p.target_version == "2.0"
    assert only(run(fake, [("x", "1.0")], options=Options(allow_prereleases=True))).target_version == "2.0rc1"


def test_prerelease_locked_version_may_move_to_a_prerelease_fix(fake):
    fake.add_vuln(vuln("A", "x", fixed="2.0rc2"), [("x", "2.0rc1")])
    fake.add_package("x", {"2.0rc1": release(OLD), "2.0rc2": release(FRESH)})
    assert only(run(fake, [("x", "2.0rc1")])).target_version == "2.0rc2"


def test_only_prerelease_fix_available_means_no_fix(fake):
    fake.add_vuln(vuln("A", "x", fixed="2.0rc1"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "2.0rc1": release(FRESH)})
    p = only(run(fake, [("x", "1.0")]))
    assert p.status == "no-fix" and "pre-release" in p.findings[0].note


def test_yanked_fix_falls_through_to_the_next_release(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release((FRESH, True)), "1.2": release("2026-12-11T00:00:00Z")})
    p = only(run(fake, [("x", "1.0")]))
    assert p.target_version == "1.2" and "1.1 is yanked" in p.findings[0].note


def test_yanked_everything_is_no_fix(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release((FRESH, True))})
    assert only(run(fake, [("x", "1.0")])).status == "no-fix"


def test_fixed_version_missing_from_pypi_uses_the_next_release(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.5"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.6": release(FRESH)})
    assert only(run(fake, [("x", "1.0")])).target_version == "1.6"


def test_pep440_equal_versions_match(fake):
    fake.add_vuln(vuln("A", "x", fixed="2.0"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "2.0.0": release(FRESH)})
    assert only(run(fake, [("x", "1.0")])).target_version == "2.0.0"


def test_next_release_is_skipped_if_it_is_still_in_an_affected_range(fake):
    rec = vuln("A", "x", fixed="1.1", extra_ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "1.1"}, {"fixed": "1.2"}]}])
    fake.add_vuln(rec, [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(OLD), "1.2": release(FRESH)})
    # 1.1 is the stated fix for [0,1.1) but a second range says [1.1,1.2) is affected again
    assert only(run(fake, [("x", "1.0")])).target_version == "1.2"


def test_fix_uploaded_is_the_last_file_so_late_wheels_are_covered(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release("2026-12-01T00:00:00Z", "2026-12-10T00:00:00Z")})
    p = only(run(fake, [("x", "1.0")]))
    # the sdist is outside the window, the wheel is not: exempting only the first file would break the install
    assert p.status == "blocked" and p.exemption_value == "2026-12-10T00:00:01Z"


def test_multiple_advisories_target_the_newest_fix(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1"), [("x", "1.0")])
    fake.add_vuln(vuln("B", "x", fixed="1.3"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(OLD), "1.3": release(FRESH)})
    p = only(run(fake, [("x", "1.0")]))
    assert p.target_version == "1.3" and p.status == "blocked"
    assert {f.advisory: f.status for f in p.findings} == {"A": "available", "B": "blocked"}
    assert any("different fixed versions" in w for w in p.warnings)


def test_aliases_are_merged_into_one_finding(fake):
    fake.add_vuln(vuln("GHSA-1", "x", fixed="1.1", aliases=["PYSEC-9", "CVE-1"]), [("x", "1.0")])
    fake.add_vuln(vuln("PYSEC-9", "x", fixed="1.1", aliases=["GHSA-1", "CVE-1"]), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(FRESH)})
    p = only(run(fake, [("x", "1.0")]))
    assert len(p.findings) == 1 and p.findings[0].advisory == "GHSA-1" and set(p.findings[0].aliases) == {"PYSEC-9", "CVE-1"}


def test_alias_group_keeps_the_most_demanding_fix(fake):
    fake.add_vuln(vuln("GHSA-1", "x", fixed="1.1", aliases=["PYSEC-9"]), [("x", "1.0")])
    fake.add_vuln(vuln("PYSEC-9", "x", fixed="1.2", aliases=["GHSA-1"]), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(OLD), "1.2": release(FRESH)})
    assert only(run(fake, [("x", "1.0")])).target_version == "1.2"


# ---- advisory shapes ----------------------------------------------------------------
def test_open_ended_advisory_has_no_fix(fake):
    fake.add_vuln(vuln("A", "x"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD)})
    p = only(run(fake, [("x", "1.0")]))
    assert p.status == "no-fix" and "no fixed version" in p.findings[0].note


def test_last_affected_only_is_no_fix(fake):
    fake.add_vuln(vuln("A", "x", last_affected="1.0"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD)})
    assert "last affected" in only(run(fake, [("x", "1.0")])).findings[0].note


def test_ranges_choose_the_interval_that_contains_the_locked_version(fake):
    rec = vuln("A", "x", introduced="0", fixed="1.5", extra_ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.4"}]}])
    fake.add_vuln(rec, [("x", "2.1")])
    fake.add_package("x", {"2.1": release(OLD), "1.5": release(OLD), "2.4": release(FRESH), "2.5": release(OLD)})
    assert only(run(fake, [("x", "2.1")])).target_version == "2.4"


def test_semver_ranges_work_and_git_ranges_are_ignored(fake):
    rec = vuln("A", "x", fixed="1.1", rtype="SEMVER", extra_ranges=[{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}])
    fake.add_vuln(rec, [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(FRESH)})
    assert only(run(fake, [("x", "1.0")])).target_version == "1.1"


def test_other_ecosystems_with_the_same_name_do_not_count(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1", ecosystem="npm"), [("x", "1.0")])
    fake.add_package("x", {"1.0": release(OLD), "1.1": release(FRESH)})
    assert only(run(fake, [("x", "1.0")])).status == "no-fix"


def test_withdrawn_advisories_are_ignored(fake):
    world(fake, withdrawn="2026-11-01T00:00:00Z")
    r = run(fake, [("certifi", "2026.7.22")])
    assert r.packages == [] and any("withdrawn" in n for n in r.notes)


@pytest.mark.parametrize("ident", ["GHSA-1", "ghsa-1", "CVE-2026-1"])
def test_ignore_by_id_or_alias(fake, ident):
    world(fake, aliases=["CVE-2026-1"])
    assert run(fake, [("certifi", "2026.7.22")], options=Options(ignore={ident.upper()})).packages == []


def test_locked_version_that_is_not_pep440(fake):
    fake.add_vuln(vuln("A", "x", fixed="1.1"), [("x", "weird")])
    fake.add_package("x", {"1.1": release(FRESH)})
    p = only(run(fake, [("x", "weird")]))
    assert p.status == "unverified" and "PEP 440" in p.warnings[0]


def test_fix_event_helpers():
    rec = vuln("A", "x", fixed="1.5")
    ivs, explicit = affected_intervals(rec, "x")
    assert len(ivs) == 1 and ivs[0].fixed and ivs[0].contains(Version("1.4.9")) and not ivs[0].contains(Version("1.5"))
    assert fix_event_for(rec, "x", Version("0.1")) == ("1.5", "")
    assert fix_event_for(rec, "x", Version("9.0"))[0] is None
    assert fix_event_for(rec, "other", Version("0.1"))[0] is None


def test_explicit_version_lists_only(fake):
    rec = vuln("A", "x", versions=["1.0"])
    rec["affected"][0]["ranges"] = []
    assert affected_intervals(rec, "x")[1] == {"1.0"} and fix_event_for(rec, "x", Version("1.0"))[0] is None


def test_unsorted_events_are_handled():
    rec = vuln("A", "x", fixed="1.5")
    rec["affected"][0]["ranges"][0]["events"] = [{"fixed": "1.5"}, {"introduced": "0"}]
    assert fix_event_for(rec, "x", Version("1.0")) == ("1.5", "")


# ---- warnings and failure handling ---------------------------------------------------
def test_very_fresh_fix_gets_a_review_warning(fake):
    fresh = (NOW - dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    p = only(run(world(fake, fix_uploaded=fresh), [("certifi", "2026.7.22")]))
    assert p.status == "blocked" and any("3 h old" in w for w in p.warnings) and p.fresh_hours == pytest.approx(3, abs=0.01)
    assert not only(run(world(type(fake)()), [("certifi", "2026.7.22")])).warnings


def test_target_that_is_itself_affected_is_flagged(fake):
    world(fake)
    fake.add_vuln(vuln("GHSA-2", "certifi", introduced="2026.10.19", fixed="2027.1.1"), [("certifi", "2026.10.19")])
    p = only(run(fake, [("certifi", "2026.7.22")]))
    assert p.residual == ["GHSA-2"] and any("itself listed" in w for w in p.warnings)
    p = only(run(fake, [("certifi", "2026.7.22")], options=Options(check_target=False)))
    assert p.residual == []


def test_osv_down_raises(fake):
    fake.fail["querybatch"] = NetworkError("connection refused")
    with pytest.raises(NetworkError):
        run(world(fake), [("certifi", "2026.7.22")])


def test_pypi_failure_marks_only_that_package_unverified(fake):
    world(fake)
    world(fake, name="other", locked="1.0", fixed="1.1")
    fake.fail["/pypi/other/"] = NetworkError("timed out after 20s")
    r = run(fake, [("certifi", "2026.7.22"), ("other", "1.0")])
    st = {p.package: p.status for p in r.packages}
    assert st == {"certifi": "blocked", "other": "unverified"} and any("timed out" in e for e in r.errors)


def test_package_missing_from_pypi(fake):
    fake.add_vuln(vuln("A", "ghost", fixed="2"), [("ghost", "1")])
    r = run(fake, [("ghost", "1")])
    assert only(r).status == "unverified" and any("not on PyPI" in e for e in r.errors)


def test_advisory_detail_failure_is_unverified_not_silent(fake):
    world(fake)
    fake.fail["/v1/vulns/GHSA-1"] = NetworkError("HTTP 503")
    r = run(fake, [("certifi", "2026.7.22")])
    assert only(r).status == "unverified" and r.errors


def test_stale_exemptions_are_listed(fake, tmp_path):
    toml = ('[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\n'
            'old = "2026-10-01T00:00:00Z"\nfresh = "2026-12-10T00:00:00Z"\nlonger = "30 days"\nopen = false\n')
    r = run(fake, [], tmp_path=tmp_path, toml=toml)
    assert [s.key for s in r.stale] == ["old"] and r.unbounded == ["open"]
    assert "stricter" in r.stale[0].reason
