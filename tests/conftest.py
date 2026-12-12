"""Shared fixtures: an in-memory OSV + PyPI so no test needs the network."""
import datetime as dt
import threading

import pytest

from cooldown_exempt.client import Client
from cooldown_exempt.errors import NetworkError
from cooldown_exempt.names import normalize

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 13, 0, 0, 0, tzinfo=UTC)
NOW_ISO = "2026-12-13T00:00:00Z"


def vuln(vid, name, introduced="0", fixed=None, last_affected=None, aliases=(), summary="a bug",
         withdrawn=None, versions=None, rtype="ECOSYSTEM", extra_ranges=None, ecosystem="PyPI"):
    events = [{"introduced": introduced}]
    if fixed:
        events.append({"fixed": fixed})
    if last_affected:
        events.append({"last_affected": last_affected})
    rng = [{"type": rtype, "events": events}] + (extra_ranges or [])
    aff = {"package": {"name": name, "ecosystem": ecosystem}, "ranges": rng}
    if versions:
        aff["versions"] = versions
    out = {"id": vid, "aliases": list(aliases), "summary": summary, "affected": [aff]}
    if withdrawn:
        out["withdrawn"] = withdrawn
    return out


def release(*files):
    """release("2026-10-20T02:24:15.072385Z") or release(("2026-..", True)) for yanked files."""
    out = []
    for f in files:
        if isinstance(f, tuple):
            out.append({"upload_time_iso_8601": f[0], "yanked": f[1]})
        else:
            out.append({"upload_time_iso_8601": f, "yanked": False})
    return out


class FakeClient(Client):
    def __init__(self):
        self.hits = {}        # (name, version) -> [vuln ids]
        self.vulns = {}       # id -> record
        self.pypi = {}        # name -> {version: [files]}
        self.fail = {}        # url substring -> NetworkError
        self.page_size = None
        self.calls = []
        self._lock = threading.Lock()

    # --- builders -------------------------------------------------------
    def add_vuln(self, record, hits):
        self.vulns[record["id"]] = record
        for key in hits:
            self.hits.setdefault(key, []).append(record["id"])
        return self

    def add_package(self, name, releases):
        self.pypi[name] = releases
        return self

    # --- Client interface -------------------------------------------------
    def _maybe_fail(self, url):
        for needle, exc in self.fail.items():
            if needle in url:
                raise exc

    def get_json(self, url):
        with self._lock:
            self.calls.append(("GET", url))
        self._maybe_fail(url)
        if "/v1/vulns/" in url:
            vid = url.rsplit("/", 1)[1]
            if vid not in self.vulns:
                raise NetworkError("404", status=404)
            return self.vulns[vid]
        if "/pypi/" in url and url.endswith("/json"):
            name = url.split("/pypi/")[1].rsplit("/json", 1)[0]
            if name not in self.pypi:
                raise NetworkError("404", status=404)
            return {"info": {"name": name}, "releases": self.pypi[name]}
        raise AssertionError("unexpected GET " + url)

    def post_json(self, url, body):
        with self._lock:
            self.calls.append(("POST", url))
        self._maybe_fail(url)
        assert url.endswith("/v1/querybatch")
        results = []
        for q in body["queries"]:
            ids = self.hits.get((normalize(q["package"]["name"]), q["version"]), [])
            if self.page_size:
                start = int(q.get("page_token", 0))
                page = ids[start:start + self.page_size]
                r = {"vulns": [{"id": i, "modified": "x"} for i in page]} if page else {}
                if start + self.page_size < len(ids):
                    r["next_page_token"] = str(start + self.page_size)
                results.append(r)
            else:
                results.append({"vulns": [{"id": i, "modified": "x"} for i in ids]} if ids else {})
        return {"results": results}


@pytest.fixture
def fake():
    return FakeClient()


@pytest.fixture
def now():
    return NOW


def certifi_world(fake, fix_uploaded="2026-10-20T02:24:15.072385Z"):
    """The 22 Oct 2026 scenario from the README: certifi 2026.7.22 is vulnerable, 2026.10.19 fixes it."""
    fake.add_vuln(vuln("GHSA-6q48-6c7w-9gw2", "certifi", fixed="2026.10.19", aliases=["PYSEC-2026-4320"],
                       summary="certifi trusts compromised roots"), [("certifi", "2026.7.22")])
    fake.add_package("certifi", {
        "2026.7.22": release("2026-07-22T10:00:00Z"),
        "2026.10.19": release(fix_uploaded),
    })
    return fake


UV_LOCK_CERTIFI = """version = 1
requires-python = ">=3.11"

[[package]]
name = "certifi"
version = "2026.7.22"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "certifi" }]
"""

PYPROJECT_7D = """[project]
name = "demo"
version = "0.1.0"
dependencies = ["certifi"]

[tool.uv]
exclude-newer = "7 days"
"""


@pytest.fixture
def project(tmp_path):
    (tmp_path / "uv.lock").write_text(UV_LOCK_CERTIFI)
    (tmp_path / "pyproject.toml").write_text(PYPROJECT_7D)
    return tmp_path
