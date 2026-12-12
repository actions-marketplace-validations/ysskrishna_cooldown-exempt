import datetime as dt

import pytest

from cooldown_exempt.config import load_cooldown
from cooldown_exempt.errors import ConfigError

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 13, 0, 0, tzinfo=UTC)


def write(tmp_path, name, text):
    (tmp_path / name).write_text(text)


def test_relative_cooldown_from_pyproject(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\n')
    cd = load_cooldown(tmp_path, NOW)
    assert cd.configured and cd.kind == "duration"
    assert cd.instant == NOW - dt.timedelta(days=7)
    assert "pyproject.toml" in cd.source and cd.layout == "pyproject"


def test_absolute_cooldown(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "2026-10-15T00:00:00Z"\n')
    cd = load_cooldown(tmp_path, NOW)
    assert cd.kind == "timestamp" and cd.instant == dt.datetime(2026, 10, 15, tzinfo=UTC)


def test_unquoted_toml_datetime(tmp_path):
    write(tmp_path, "pyproject.toml", "[tool.uv]\nexclude-newer = 2026-10-15T00:00:00Z\n")
    cd = load_cooldown(tmp_path, NOW)
    assert cd.instant == dt.datetime(2026, 10, 15, tzinfo=UTC)


def test_uv_toml_wins_over_pyproject(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\n')
    write(tmp_path, "uv.toml", 'exclude-newer = "3 days"\n')
    cd = load_cooldown(tmp_path, NOW)
    assert cd.span == dt.timedelta(days=3) and cd.layout == "uv.toml"
    assert any("ignores [tool.uv]" in n for n in cd.notes)


def test_no_config_means_not_configured(tmp_path):
    cd = load_cooldown(tmp_path, NOW)
    assert not cd.configured and "no cooldown" in cd.describe()


def test_pyproject_without_tool_uv(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\n')
    assert not load_cooldown(tmp_path, NOW).configured


def test_cli_override_beats_file(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\n')
    cd = load_cooldown(tmp_path, NOW, override="14 days")
    assert cd.span == dt.timedelta(days=14) and cd.source == "--cooldown"


def test_override_without_any_file(tmp_path):
    cd = load_cooldown(tmp_path, NOW, override="2 weeks")
    assert cd.configured and cd.config_path is None


def test_exemptions_parsed_and_normalised(tmp_path):
    write(tmp_path, "pyproject.toml", '''[tool.uv]
exclude-newer = "7 days"

[tool.uv.exclude-newer-package]
Django_Rest = "2026-10-20T02:24:16Z"
certifi = false
urllib3 = "1 day"
''')
    cd = load_cooldown(tmp_path, NOW)
    assert set(cd.exemptions) == {"django-rest", "certifi", "urllib3"}
    assert cd.exemptions["certifi"].kind == "disabled"
    assert cd.exemptions["urllib3"].kind == "duration"
    assert cd.exemptions["django-rest"].key == "Django_Rest"


def test_inline_exemption_table(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\nexclude-newer-package = { certifi = "2026-10-20T02:24:16Z" }\n')
    assert "certifi" in load_cooldown(tmp_path, NOW).exemptions


def test_bad_values_name_the_file_and_key(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\nexclude-newer-package = { certifi = "soon" }\n')
    with pytest.raises(ConfigError, match="certifi"):
        load_cooldown(tmp_path, NOW)
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "1 month"\n')
    with pytest.raises(ConfigError, match="days"):
        load_cooldown(tmp_path, NOW)
    write(tmp_path, "pyproject.toml", "[tool.uv]\nexclude-newer = false\n")
    with pytest.raises(ConfigError, match="false"):
        load_cooldown(tmp_path, NOW)
    write(tmp_path, "pyproject.toml", "[tool.uv]\nexclude-newer-package = 3\n")
    with pytest.raises(ConfigError, match="table"):
        load_cooldown(tmp_path, NOW)


def test_invalid_toml_is_a_config_error(tmp_path):
    write(tmp_path, "pyproject.toml", "[tool.uv\n")
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_cooldown(tmp_path, NOW)


def test_explicit_config_missing(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_cooldown(tmp_path, NOW, config_path=tmp_path / "nope.toml")


def test_requirements_mode_prefers_pip_section(tmp_path):
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\n[tool.uv.pip]\nexclude-newer = "3 days"\n')
    assert load_cooldown(tmp_path, NOW, requirements_mode=True).span == dt.timedelta(days=3)
    assert load_cooldown(tmp_path, NOW, requirements_mode=False).span == dt.timedelta(days=7)


def test_lockfile_options_are_the_last_resort(tmp_path):
    opts = {"exclude-newer": "0001-01-01T00:00:00Z", "exclude-newer-span": "P7D",
            "exclude-newer-package": {"certifi": {"timestamp": "0001-01-01T00:00:00Z", "span": "P1D"}, "urllib3": False}}
    cd = load_cooldown(tmp_path, NOW, lock_options=opts)
    assert cd.span == dt.timedelta(days=7) and "uv.lock" in cd.source
    assert cd.exemptions["certifi"].span == dt.timedelta(days=1)
    assert cd.exemptions["urllib3"].kind == "disabled"
    # a real file wins
    write(tmp_path, "pyproject.toml", '[tool.uv]\nexclude-newer = "2 days"\n')
    assert load_cooldown(tmp_path, NOW, lock_options=opts).span == dt.timedelta(days=2)


def test_lockfile_absolute_timestamp(tmp_path):
    cd = load_cooldown(tmp_path, NOW, lock_options={"exclude-newer": "2026-10-15T00:00:00Z"})
    assert cd.kind == "timestamp"
    assert not load_cooldown(tmp_path, NOW, lock_options={"exclude-newer": "0001-01-01T00:00:00Z"}).configured
