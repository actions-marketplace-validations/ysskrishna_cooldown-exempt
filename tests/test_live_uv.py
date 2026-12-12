"""End-to-end against the real uv binary, OSV and PyPI. Skipped unless COOLDOWN_EXEMPT_LIVE=1 and uv is installed.

Proves the claim the whole tool rests on: with the cooldown in place uv will not take the fix, and after the
proposed exemption is written (by --write) the pinned upgrade command does take it, and nothing newer.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

pytestmark = [pytest.mark.live,
              pytest.mark.skipif(os.environ.get("COOLDOWN_EXEMPT_LIVE") != "1", reason="set COOLDOWN_EXEMPT_LIVE=1"),
              pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed")]


def uv(args, cwd):
    return subprocess.run(["uv"] + args, cwd=cwd, capture_output=True, text=True)


def locked(cwd, name):
    text = (cwd / "uv.lock").read_text()
    return re.search(r'\[\[package\]\]\nname = "%s"\nversion = "([^"]+)"' % name, text).group(1)


def tool(args, cwd):
    return subprocess.run([sys.executable, "-m", "cooldown_exempt"] + args, cwd=cwd, capture_output=True, text=True)


def test_uv_takes_the_fix_only_after_the_exemption(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["certifi==2024.2.2"]\n\n'
        '[tool.uv]\nexclude-newer = "2024-03-01T00:00:00Z"\n')
    assert uv(["lock"], tmp_path).returncode == 0 and locked(tmp_path, "certifi") == "2024.2.2"
    # loosen the requirement so a newer certifi would be allowed if the cooldown did not hide it
    pp = tmp_path / "pyproject.toml"
    pp.write_text(pp.read_text().replace("certifi==2024.2.2", "certifi>=2024.2.2"))

    res = tool(["--format", "json"], tmp_path)
    assert res.returncode == 1, res.stdout + res.stderr
    report = json.loads(res.stdout)
    target = report["packages"][0]["target_version"]

    uv(["lock", "--upgrade-package", "certifi"], tmp_path)
    assert locked(tmp_path, "certifi") == "2024.2.2", "the cooldown should hide every newer certifi"

    assert tool(["--write"], tmp_path).returncode == 0
    assert "[tool.uv.exclude-newer-package]" in pp.read_text()
    res = uv(["lock", "--upgrade-package", "certifi==%s" % target], tmp_path)
    assert res.returncode == 0, res.stderr
    assert locked(tmp_path, "certifi") == target
    assert tool(["--format", "json"], tmp_path).returncode in (0, 1)       # re-run is stable, never a crash
