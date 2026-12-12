import io
import json
import urllib.error

import pytest

from cooldown_exempt.client import UrllibClient
from cooldown_exempt.errors import NetworkError
from cooldown_exempt.models import Dependency
from cooldown_exempt.osv import Osv
from cooldown_exempt.pypi import PackageNotFound, PyPI

from conftest import FakeClient, release, vuln


# ---- OSV -----------------------------------------------------------------
def test_querybatch_maps_results_in_order(fake):
    fake.add_vuln(vuln("A", "a", fixed="2"), [("a", "1")])
    out = Osv(fake).query_batch([Dependency("a", "1"), Dependency("b", "1")])
    assert out == [["A"], []]


def test_querybatch_follows_pagination(fake):
    for i in range(5):
        fake.add_vuln(vuln("V%d" % i, "a", fixed="2"), [("a", "1")])
    fake.page_size = 2
    out = Osv(fake).query_batch([Dependency("a", "1")])
    assert out == [["V0", "V1", "V2", "V3", "V4"]]
    assert len([c for c in fake.calls if c[0] == "POST"]) == 3


def test_querybatch_chunks_at_1000(fake):
    deps = [Dependency("p%d" % i, "1") for i in range(2300)]
    Osv(fake).query_batch(deps)
    assert len([c for c in fake.calls if c[0] == "POST"]) == 3


def test_querybatch_rejects_malformed_response():
    class Bad(FakeClient):
        def post_json(self, url, body):
            return {"results": []}
    with pytest.raises(NetworkError, match="unexpected"):
        Osv(Bad()).query_batch([Dependency("a", "1")])


def test_querybatch_endless_pagination_is_stopped():
    class Loop(FakeClient):
        def post_json(self, url, body):
            return {"results": [{"vulns": [], "next_page_token": "again"}] * len(body["queries"])}
    with pytest.raises(NetworkError, match="pagination"):
        Osv(Loop()).query_batch([Dependency("a", "1")])


def test_get_vulns_caches_and_reports_failures(fake):
    fake.add_vuln(vuln("A", "a", fixed="2"), [])
    osv = Osv(fake)
    got = osv.get_vulns(["A", "A", "MISSING"])
    assert list(got) == ["A"]
    assert any("MISSING" in f for f in osv.failed)
    n = len(fake.calls)
    osv.get_vulns(["A"])
    assert len(fake.calls) == n          # cached


# ---- PyPI ----------------------------------------------------------------
def test_pypi_releases_parse_times_yanks_and_skip_junk(fake):
    fake.add_package("p", {
        "1.0": release("2026-01-01T00:00:00Z", "2026-01-03T00:00:00.5Z"),
        "1.1": release(("2026-02-01T00:00:00Z", True), ("2026-02-01T00:00:01Z", True)),
        "1.2": release(("2026-03-01T00:00:00Z", True), "2026-03-01T00:00:01Z"),
        "1.3": [],                                    # no files: not installable
        "weird-version": release("2026-04-01T00:00:00Z"),
        "1.4": [{"upload_time": "2026-05-01T00:00:00"}],   # only the old key
    })
    rel = PyPI(fake).releases("p")
    assert set(rel) == {"1.0", "1.1", "1.2", "1.4"}
    assert rel["1.0"].first_upload.day == 1 and rel["1.0"].last_upload.day == 3
    assert rel["1.1"].yanked and not rel["1.2"].yanked


def test_pypi_404_is_package_not_found(fake):
    with pytest.raises(PackageNotFound):
        PyPI(fake).releases("ghost")


def test_pypi_garbage_response():
    class Bad(FakeClient):
        def get_json(self, url):
            return {"nope": 1}
    with pytest.raises(NetworkError, match="unexpected"):
        PyPI(Bad()).releases("p")


def test_pypi_prefetch_collects_errors(fake):
    fake.add_package("ok", {"1": release("2026-01-01T00:00:00Z")})
    fake.fail["/pypi/slow/"] = NetworkError("timed out")
    res = PyPI(fake).prefetch(["ok", "slow", "ghost"])
    assert res["ok"] is None and "timed out" in res["slow"] and "not on PyPI" in res["ghost"]


# ---- HTTP client ------------------------------------------------------------
class Resp:
    def __init__(self, body):
        self._b = body
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def http_error(code):
    return urllib.error.HTTPError("http://x", code, "err", {}, io.BytesIO(b""))


def scripted(*steps):
    steps = list(steps)
    seen = []

    def opener(req, timeout=None):
        seen.append((req, timeout))
        step = steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        return Resp(step)
    return opener, seen


def test_client_retries_then_succeeds():
    sleeps = []
    opener, seen = scripted(http_error(503), TimeoutError("slow"), json.dumps({"ok": 1}).encode())
    c = UrllibClient(retries=2, sleep=sleeps.append, opener=opener, timeout=5)
    assert c.get_json("http://x") == {"ok": 1}
    assert len(seen) == 3 and sleeps == [0.8, 1.6] and seen[0][1] == 5


def test_client_gives_up_after_retries():
    opener, seen = scripted(http_error(500), http_error(500))
    c = UrllibClient(retries=1, sleep=lambda s: None, opener=opener)
    with pytest.raises(NetworkError, match="HTTP 500") as ei:
        c.get_json("http://x")
    assert ei.value.status == 500 and len(seen) == 2


def test_client_does_not_retry_404():
    opener, seen = scripted(http_error(404))
    with pytest.raises(NetworkError) as ei:
        UrllibClient(sleep=lambda s: None, opener=opener).get_json("http://x")
    assert ei.value.status == 404 and len(seen) == 1


def test_client_url_error_and_dns_failure():
    opener, _ = scripted(urllib.error.URLError("name resolution failed"))
    with pytest.raises(NetworkError, match="name resolution"):
        UrllibClient(retries=0, opener=opener).get_json("http://x")


def test_client_non_json_body():
    opener, _ = scripted(b"<html>captive portal</html>")
    with pytest.raises(NetworkError, match="not JSON"):
        UrllibClient(retries=0, opener=opener).get_json("http://x")


def test_client_post_sends_json_and_user_agent():
    opener, seen = scripted(b"{}")
    UrllibClient(retries=0, opener=opener).post_json("http://x", {"a": 1})
    req = seen[0][0]
    assert json.loads(req.data) == {"a": 1}
    assert req.get_header("Content-type") == "application/json"
    assert req.get_header("User-agent").startswith("cooldown-exempt/")
