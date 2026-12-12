import io
import json
import subprocess
import sys

import pytest

from cooldown_exempt.cli import run
from cooldown_exempt.errors import NetworkError

from conftest import FakeClient, NOW_ISO, certifi_world, release, vuln

FIX_IN_WINDOW = "2026-12-10T02:24:15.072385Z"


def cli(argv, fake, cwd=None):
    out, err = io.StringIO(), io.StringIO()
    argv = list(argv) + ["--now", NOW_ISO]
    code = run(argv, client=fake, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def blocked_world(fake):
    return certifi_world(fake, fix_uploaded=FIX_IN_WINDOW)


def test_blocked_fix_exits_1_and_prints_the_snippet(project, fake):
    code, out, err = cli([str(project)], blocked_world(fake))
    assert code == 1
    assert 'certifi = "2026-12-10T02:24:16Z"' in out and "uv lock --upgrade-package certifi==2026.10.19" in out
    assert (project / "pyproject.toml").read_text().count("certifi") == 1       # unchanged: read-only without --write


def test_fix_outside_the_window_exits_0(project, fake):
    code, out, _ = cli([str(project)], certifi_world(fake))
    assert code == 0 and "AVAILABLE" in out and "Proposed" not in out


def test_fail_on_levels(project, fake):
    certifi_world(fake)
    assert cli([str(project)], fake)[0] == 0
    assert cli([str(project), "--fail-on", "fixable"], fake)[0] == 1
    assert cli([str(project), "--fail-on", "any"], fake)[0] == 1
    assert cli([str(project), "--fail-on", "never"], blocked_world(FakeClient()))[0] == 0
    assert cli([str(project), "--exit-zero"], blocked_world(FakeClient()))[0] == 0


def test_any_counts_unfixable_advisories(project, fake):
    fake.add_vuln(vuln("A", "certifi"), [("certifi", "2026.7.22")])
    fake.add_package("certifi", {"2026.7.22": release("2026-01-01T00:00:00Z")})
    assert cli([str(project)], fake)[0] == 0
    assert cli([str(project), "--fail-on", "fixable"], fake)[0] == 0
    assert cli([str(project), "--fail-on", "any"], fake)[0] == 1


def test_clean_repo(project, fake):
    code, out, _ = cli([str(project)], fake)
    assert code == 0 and "no known vulnerabilities in 1 checked packages" in out


def test_json_stdout_and_files(project, fake, tmp_path):
    blocked_world(fake)
    j, s, m = tmp_path / "r.json", tmp_path / "r.sarif", tmp_path / "r.md"
    code, out, _ = cli([str(project), "--format", "json", "--json-out", str(j), "--sarif-out", str(s), "--markdown-out", str(m)], fake)
    assert code == 1
    assert json.loads(out) == json.loads(j.read_text()) and json.loads(out)["exemptions"] == {"certifi": "2026-12-10T02:24:16Z"}
    assert json.loads(s.read_text())["runs"][0]["results"] and m.read_text().startswith("## cooldown-exempt")


@pytest.mark.parametrize("fmt,needle", [("markdown", "## cooldown-exempt"), ("sarif", '"version": "2.1.0"'), ("toml", "[tool.uv.exclude-newer-package]")])
def test_other_formats(project, fake, fmt, needle):
    code, out, _ = cli([str(project), "--format", fmt], blocked_world(fake))
    assert code == 1 and needle in out


def test_toml_format_is_empty_when_nothing_is_blocked(project, fake):
    assert cli([str(project), "--format", "toml"], certifi_world(fake))[1] == ""


def test_github_annotations(project, fake):
    code, out, _ = cli([str(project), "--github-annotations"], blocked_world(fake))
    assert "::error file=" in out and "title=cooldown-exempt::" in out


def test_write_adds_the_exemption_and_keeps_the_file_valid(project, fake):
    code, out, err = cli([str(project), "--write"], blocked_world(fake))
    assert code == 0 and "wrote 1 exemption(s)" in err and "now run: uv lock --upgrade-package certifi==2026.10.19" in err
    text = (project / "pyproject.toml").read_text()
    assert '[tool.uv.exclude-newer-package]\ncertifi = "2026-12-10T02:24:16Z"  # GHSA-6q48-6c7w-9gw2' in text
    # second run: the exemption is in place, the fix is visible, nothing blocked any more
    code, out, _ = cli([str(project)], blocked_world(FakeClient()))
    assert code == 0 and "EXEMPTED" in out


def test_write_updates_an_insufficient_entry(project, fake):
    pp = project / "pyproject.toml"
    pp.write_text(pp.read_text() + '\n[tool.uv.exclude-newer-package]\ncertifi = "2026-12-01T00:00:00Z"\nruff = false\n')
    code, _, err = cli([str(project), "--write"], blocked_world(fake))
    text = pp.read_text()
    assert code == 0 and 'certifi = "2026-12-10T02:24:16Z"' in text and "ruff = false" in text and sum(l.startswith("certifi =") for l in text.splitlines()) == 1


def test_write_to_uv_toml(project, fake):
    (project / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0"\n')
    (project / "uv.toml").write_text('exclude-newer = "7 days"\n')
    code, out, err = cli([str(project), "--write"], blocked_world(fake))
    assert code == 0 and "[exclude-newer-package]" in (project / "uv.toml").read_text()
    assert "pyproject" not in (project / "uv.toml").read_text()


def test_prune_requires_write(project, fake):
    code, _, err = cli([str(project), "--prune"], fake)
    assert code == 2 and "--prune only works together with --write" in err


def test_prune_removes_stale_entries(project, fake):
    pp = project / "pyproject.toml"
    pp.write_text(pp.read_text() + '\n[tool.uv.exclude-newer-package]\nold = "2026-09-01T00:00:00Z"\nkeep = "2026-12-12T00:00:00Z"\n')
    code, _, err = cli([str(project), "--write", "--prune"], fake)
    text = pp.read_text()
    assert code == 0 and "old =" not in text and "keep =" in text and "removed 1 stale" in err


def test_write_without_a_config_file_is_refused(tmp_path, fake):
    (tmp_path / "uv.lock").write_text('version = 1\n[[package]]\nname = "certifi"\nversion = "2026.7.22"\nsource = { registry = "https://pypi.org/simple" }\n')
    code, _, err = cli([str(tmp_path), "--cooldown", "7 days", "--write"], blocked_world(fake))
    assert code == 2 and "--write needs" in err


def test_missing_lockfile(tmp_path, fake):
    code, _, err = cli([str(tmp_path)], fake)
    assert code == 2 and "no uv.lock or requirements.txt" in err
    assert cli([str(tmp_path / "nope")], fake)[0] == 2


def test_lock_and_requirements_together_are_rejected(project, fake):
    assert cli(["--lock", str(project / "uv.lock"), "--requirements", "x.txt"], fake)[0] == 2


def test_invalid_cooldown_value(project, fake):
    code, _, err = cli([str(project), "--cooldown", "1 month"], fake)
    assert code == 2 and "days" in err
    assert run([str(project), "--now", "yesterday"], client=fake, stdout=io.StringIO(), stderr=io.StringIO()) == 2


def test_broken_pyproject_is_exit_2(project, fake):
    (project / "pyproject.toml").write_text("[tool.uv\n")
    code, _, err = cli([str(project)], fake)
    assert code == 2 and "not valid TOML" in err


def test_no_cooldown_configured(project, fake):
    (project / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0"\n')
    code, out, _ = cli([str(project)], fake)
    assert code == 0 and "no cooldown configured" in out and fake.calls == []
    code, _, err = cli([str(project), "--require-cooldown"], fake)
    assert code == 2 and "--require-cooldown" in err


def test_cooldown_flag_overrides_the_file(project, fake):
    certifi_world(fake, fix_uploaded="2026-11-20T00:00:00Z")
    assert cli([str(project)], fake)[0] == 0
    code, out, _ = cli([str(project), "--cooldown", "60 days"], fake)
    assert code == 1


def test_cooldown_comes_from_the_lockfile_when_no_config(tmp_path, fake):
    (tmp_path / "uv.lock").write_text('version = 1\n[options]\nexclude-newer = "0001-01-01T00:00:00Z"\nexclude-newer-span = "P7D"\n\n'
                                      '[[package]]\nname = "certifi"\nversion = "2026.7.22"\nsource = { registry = "https://pypi.org/simple" }\n')
    code, out, _ = cli([str(tmp_path)], blocked_world(fake))
    assert code == 1 and "uv.lock" in out


# ---- network failures --------------------------------------------------------------------------
def test_osv_unreachable_exits_3_with_a_clear_message(project, fake):
    fake.fail["querybatch"] = NetworkError("api.osv.dev -> timed out")
    code, out, err = cli([str(project)], fake)
    assert code == 3 and "could not reach OSV" in err and "timed out" in err
    assert cli([str(project), "--allow-errors"], fake)[0] == 0
    assert cli([str(project), "--exit-zero"], fake)[0] == 0
    code, out, _ = cli([str(project), "--format", "json"], fake)
    assert json.loads(out)["error"].startswith("api.osv.dev")


def test_pypi_unreachable_exits_3_unless_something_worse_was_found(project, fake):
    blocked_world(fake)
    fake.fail["/pypi/certifi/"] = NetworkError("connection reset")
    code, out, _ = cli([str(project)], fake)
    assert code == 3 and "UNVERIFIED" in out and "connection reset" in out
    assert cli([str(project), "--allow-errors"], fake)[0] == 0


def test_partial_failure_still_reports_blocked_as_1(project, fake):
    (project / "uv.lock").write_text((project / "uv.lock").read_text() + '\n[[package]]\nname = "other"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n')
    blocked_world(fake)
    fake.add_vuln(vuln("GHSA-9", "other", fixed="1.1"), [("other", "1.0")])
    fake.add_package("other", {"1.0": release("2026-01-01T00:00:00Z"), "1.1": release("2026-12-11T00:00:00Z")})
    fake.fail["/pypi/other/"] = NetworkError("timed out")
    assert cli([str(project)], fake)[0] == 1


# ---- requirements mode ----------------------------------------------------------------------------
def test_requirements_input(tmp_path, fake):
    (tmp_path / "requirements.txt").write_text("certifi==2026.7.22 \\\n    --hash=sha256:aa\nrequests>=2\n")
    (tmp_path / "pyproject.toml").write_text('[tool.uv.pip]\nexclude-newer = "7 days"\n')
    code, out, _ = cli([str(tmp_path)], blocked_world(fake))
    assert code == 1 and "uv pip compile" in out and "--exclude-newer-package certifi=2026-12-10T02:24:16Z" in out
    assert "not pinned" in out


def test_explicit_requirements_flag_and_file_argument(tmp_path, fake):
    req = tmp_path / "prod.txt"
    req.write_text("certifi==2026.7.22\n")
    blocked_world(fake)
    assert cli(["--requirements", str(req), "--cooldown", "7 days"], fake)[0] == 1
    assert cli([str(req), "--cooldown", "7 days"], fake)[0] == 1


def test_module_entry_point_prints_version():
    out = subprocess.run([sys.executable, "-m", "cooldown_exempt", "--version"], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.startswith("cooldown-exempt ")
