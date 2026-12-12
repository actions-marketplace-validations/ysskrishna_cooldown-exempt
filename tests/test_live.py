"""Read-only checks against the real OSV and PyPI APIs. Skipped unless COOLDOWN_EXEMPT_LIVE=1.

They only assert facts that stay true (old certifi has advisories whose fixes shipped long ago),
never the age of a release relative to today."""
import os

import pytest

from cooldown_exempt.client import UrllibClient
from cooldown_exempt.models import Dependency
from cooldown_exempt.osv import Osv
from cooldown_exempt.pypi import PyPI
from cooldown_exempt.cli import run

pytestmark = [pytest.mark.live, pytest.mark.skipif(os.environ.get("COOLDOWN_EXEMPT_LIVE") != "1", reason="set COOLDOWN_EXEMPT_LIVE=1")]


def test_live_osv_and_pypi_roundtrip():
    client = UrllibClient(timeout=30)
    osv = Osv(client)
    ids = osv.query_batch([Dependency("certifi", "2024.2.2"), Dependency("certifi", "2026.10.19"), Dependency("this-package-does-not-exist-xyz", "1.0")])
    assert ids[0], "certifi 2024.2.2 has known advisories"
    assert ids[2] == []
    vuln = osv.get_vuln(ids[0][0])
    assert vuln["id"] == ids[0][0] and vuln.get("affected")
    rel = PyPI(client).releases("certifi")
    assert "2024.2.2" in rel and rel["2024.2.2"].last_upload.year == 2024


def test_live_end_to_end_with_a_tiny_lockfile(tmp_path, capsys):
    (tmp_path / "uv.lock").write_text('version = 1\n[[package]]\nname = "certifi"\nversion = "2024.2.2"\nsource = { registry = "https://pypi.org/simple" }\n')
    # a cooldown cutoff before certifi 2024.7.4 (the GLOBALTRUST removal) was uploaded
    (tmp_path / "pyproject.toml").write_text('[tool.uv]\nexclude-newer = "2024-03-01T00:00:00Z"\n')
    code = run([str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1, out
    import json
    d = json.loads(out)
    pkg = d["packages"][0]
    assert pkg["package"] == "certifi" and pkg["status"] == "blocked" and pkg["exemption"].startswith("20")
    assert d["exemptions"]["certifi"] == pkg["exemption"]
