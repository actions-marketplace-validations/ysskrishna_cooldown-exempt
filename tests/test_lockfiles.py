import pytest

from cooldown_exempt.errors import ConfigError
from cooldown_exempt.lockfiles import parse_requirements, parse_uv_lock

LOCK = '''version = 1
requires-python = ">=3.11"

[options]
exclude-newer = "0001-01-01T00:00:00Z"
exclude-newer-span = "P7D"

[[package]]
name = "Certifi"
version = "2026.7.22"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "internal"
version = "1.0.0"
source = { registry = "https://pypi.corp.example/simple" }

[[package]]
name = "from-git"
version = "1.0.0"
source = { git = "https://github.com/x/y?rev=abc#abc" }

[[package]]
name = "local-lib"
version = "0.1.0"
source = { editable = "libs/local" }

[[package]]
name = "demo"
source = { virtual = "." }

[[package]]
name = "novers"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "certifi"
version = "2026.7.22"
source = { registry = "https://pypi.org/simple" }
'''


def test_uv_lock_registry_packages_only(tmp_path):
    p = tmp_path / "uv.lock"
    p.write_text(LOCK)
    deps, skipped, options = parse_uv_lock(p)
    assert [(d.name, d.version) for d in deps] == [("Certifi", "2026.7.22")]   # duplicate collapsed
    reasons = {s.name: s.reason for s in skipped}
    assert "not PyPI" in reasons["internal"]
    assert "git" in reasons["from-git"] and "editable" in reasons["local-lib"]
    assert "virtual" in reasons["demo"] and "no locked version" in reasons["novers"]
    assert options["exclude-newer-span"] == "P7D"


def test_uv_lock_records_line_numbers(tmp_path):
    p = tmp_path / "uv.lock"
    p.write_text(LOCK)
    deps, _, _ = parse_uv_lock(p)
    assert LOCK.splitlines()[deps[0].line - 1] == 'name = "Certifi"'


def test_uv_lock_empty_but_valid(tmp_path):
    p = tmp_path / "uv.lock"
    p.write_text("version = 1\nrequires-python = '>=3.11'\n")
    assert parse_uv_lock(p)[0] == []


@pytest.mark.parametrize("text", ["this is not toml [", "foo = 1\n", 'package = "x"\nversion = 1\n'])
def test_uv_lock_bad_input(tmp_path, text):
    p = tmp_path / "uv.lock"
    p.write_text(text)
    with pytest.raises(ConfigError):
        parse_uv_lock(p)


def test_uv_lock_missing(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        parse_uv_lock(tmp_path / "uv.lock")


REQ = '''# compiled by uv
certifi==2026.7.22 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
    # via requests
requests[socks]==2.32.0 ; python_version >= "3.9"
Django_Rest.Framework === 3.15.0  # trailing comment
unpinned>=1.0
loose==1.*
range>=1,<2
badver==not-a-version
pkg @ https://example.com/pkg.whl
-e ./local
--index-url https://example.com/simple
-c constraints.txt
git+https://github.com/x/y.git#egg=y
???garbage???
'''


def test_requirements_pins(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text(REQ)
    deps, skipped = parse_requirements(p)
    assert [(d.name, d.version) for d in deps] == [("certifi", "2026.7.22"), ("requests", "2.32.0"), ("Django_Rest.Framework", "3.15.0")]
    assert deps[0].line == 2                                 # the line the logical requirement started on
    names = {s.name: s.reason for s in skipped}
    assert "not pinned" in names["unpinned"] and "not pinned" in names["loose"] and "not pinned" in names["range"]
    assert any(k.startswith("badver") for k in names)
    assert "direct URL" in names["pkg"]


def test_requirements_recursive_include_and_cycles(tmp_path):
    (tmp_path / "base.txt").write_text("certifi==2026.7.22\n-r requirements.txt\n")
    (tmp_path / "requirements.txt").write_text("-r base.txt\nrequests==2.32.0\ncertifi==2026.7.22\n")
    deps, _ = parse_requirements(tmp_path / "requirements.txt")
    assert sorted(d.name for d in deps) == ["certifi", "requests"]


def test_requirements_missing_include(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r nope.txt\n")
    with pytest.raises(ConfigError, match="not found"):
        parse_requirements(tmp_path / "requirements.txt")


def test_requirements_empty_and_comment_only(tmp_path):
    (tmp_path / "requirements.txt").write_text("# nothing\n\n   \n")
    assert parse_requirements(tmp_path / "requirements.txt") == ([], [])


def test_requirements_not_utf8(tmp_path):
    (tmp_path / "requirements.txt").write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ConfigError):
        parse_requirements(tmp_path / "requirements.txt")
