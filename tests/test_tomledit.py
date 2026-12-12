import pytest

from cooldown_exempt import tomledit
from cooldown_exempt._toml import _toml
from cooldown_exempt.errors import ConfigError

TS = "2026-10-20T02:24:16Z"


def table(text, layout="pyproject"):
    d = _toml.loads(text)
    d = d if layout == "uv.toml" else d["tool"]["uv"]
    return d.get("exclude-newer-package")


def test_appends_a_new_table_to_pyproject():
    src = '[project]\nname = "x"\n\n[tool.uv]\nexclude-newer = "7 days"\n'
    out = tomledit.apply(src, "pyproject", [("certifi", TS, "GHSA-1: allows certifi 2026.10.19")], [])
    assert out.startswith(src.rstrip("\n"))
    assert "[tool.uv.exclude-newer-package]\ncertifi = \"2026-10-20T02:24:16Z\"  # GHSA-1" in out
    assert table(out) == {"certifi": TS}


def test_appends_a_new_table_to_uv_toml():
    out = tomledit.apply('exclude-newer = "7 days"\n', "uv.toml", [("certifi", TS, "")], [])
    assert out.endswith('[exclude-newer-package]\ncertifi = "2026-10-20T02:24:16Z"\n')
    assert table(out, "uv.toml") == {"certifi": TS}


def test_adds_to_an_existing_table_and_keeps_comments_and_following_tables():
    src = '''[tool.uv]
exclude-newer = "7 days"

[tool.uv.exclude-newer-package]
# keep this one: ruff ships weekly
ruff = "2026-11-01T00:00:00Z"

[tool.ruff]
line-length = 100
'''
    out = tomledit.apply(src, "pyproject", [("certifi", TS, "why")], [])
    assert "# keep this one: ruff ships weekly" in out and "[tool.ruff]\nline-length = 100" in out
    assert out.index("certifi") < out.index("[tool.ruff]")
    assert table(out) == {"ruff": "2026-11-01T00:00:00Z", "certifi": TS}


def test_updates_in_place_keeping_the_spelling_of_the_key():
    src = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\nCertifi = "2026-10-01T00:00:00Z"\nruff = false\n'
    out = tomledit.apply(src, "pyproject", [("Certifi", TS, "")], [])
    assert 'Certifi = "2026-10-20T02:24:16Z"' in out and "ruff = false" in out
    assert out.count("ertifi") == 1


def test_update_matches_normalised_names():
    src = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\nzope_interface = "2026-10-01T00:00:00Z"\n'
    out = tomledit.apply(src, "pyproject", [("zope_interface", TS, "")], [])
    assert table(out) == {"zope_interface": TS}


def test_inline_table_is_rewritten():
    src = '[tool.uv]\nexclude-newer = "7 days"\nexclude-newer-package = { ruff = "2026-11-01T00:00:00Z", old = false }  # keep\n'
    out = tomledit.apply(src, "pyproject", [("certifi", TS, "")], [])
    assert table(out) == {"ruff": "2026-11-01T00:00:00Z", "old": False, "certifi": TS}
    assert "# keep" in out


def test_inline_table_in_uv_toml_top_level():
    out = tomledit.apply('exclude-newer = "7 days"\nexclude-newer-package = {}\n[pip]\nfoo = 1\n', "uv.toml", [("certifi", TS, "")], [])
    assert table(out, "uv.toml") == {"certifi": TS}


def test_prune_removes_only_the_named_entries():
    src = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\nold = "2026-01-01T00:00:00Z"\nkeep = "2026-12-10T00:00:00Z"\n\n[tool.other]\nx = 1\n'
    out = tomledit.apply(src, "pyproject", [], ["old"])
    assert table(out) == {"keep": "2026-12-10T00:00:00Z"} and "[tool.other]" in out


def test_prune_and_add_together():
    src = '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.exclude-newer-package]\nold = "2026-01-01T00:00:00Z"\n'
    out = tomledit.apply(src, "pyproject", [("certifi", TS, "")], ["old"])
    assert table(out) == {"certifi": TS}


def test_dotted_package_names_are_quoted():
    out = tomledit.apply('[tool.uv]\nexclude-newer = "7 days"\n', "pyproject", [("ruamel.yaml", TS, "")], [])
    assert '"ruamel.yaml" = ' in out and table(out) == {"ruamel.yaml": TS}


def test_file_without_trailing_newline():
    out = tomledit.apply('[tool.uv]\nexclude-newer = "7 days"', "pyproject", [("certifi", TS, "")], [])
    assert table(out) == {"certifi": TS} and out.endswith("\n")


def test_nothing_to_do_returns_the_text_unchanged():
    src = '[tool.uv]\nexclude-newer = "7 days"\n'
    assert tomledit.apply(src, "pyproject", [], []) == src


@pytest.mark.parametrize("src", [
    '[tool.uv]\nexclude-newer-package.certifi = "2026-01-01T00:00:00Z"\n',
    '[tool.uv]\nexclude-newer-package = {\n  ruff = "2026-01-01T00:00:00Z",\n}\n',
])
def test_forms_it_will_not_guess_at(src):
    with pytest.raises(ConfigError):
        tomledit.apply(src, "pyproject", [("certifi", TS, "")], [])
