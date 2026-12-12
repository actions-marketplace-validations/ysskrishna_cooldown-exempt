import datetime as dt

import pytest

from cooldown_exempt import durations as d
from cooldown_exempt.errors import ConfigError

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 13, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize("text,seconds", [
    ("7 days", 7 * 86400), ("7 day", 7 * 86400), ("7d", 7 * 86400), ("1 week", 604800), ("2w", 2 * 604800),
    ("24 hours", 86400), ("36h", 36 * 3600), ("1 week 2 days", 9 * 86400), ("1d 12h", 129600),
    ("1 day, 12 hours", 129600), ("30 minutes", 1800), ("90 seconds", 90), ("  7   days ", 7 * 86400),
    ("P7D", 7 * 86400), ("P1W", 604800), ("P1W2D", 9 * 86400), ("PT36H", 36 * 3600), ("P1DT12H", 129600), ("p7d", 7 * 86400),
])
def test_durations(text, seconds):
    assert d.parse_duration(text).total_seconds() == seconds


@pytest.mark.parametrize("text", ["1 month", "2 years", "3 mo", "P1M", "P1Y", "P1Y2M"])
def test_calendar_units_rejected_like_uv(text):
    with pytest.raises(ConfigError, match="days"):
        d.parse_duration(text)


@pytest.mark.parametrize("text", ["", "soon", "7", "days", "7 fortnights", "2026-10-15"])
def test_not_a_duration(text):
    assert d.parse_duration(text) is None


def test_timestamps():
    assert d.parse_timestamp("2026-10-20T02:24:16Z") == dt.datetime(2026, 10, 20, 2, 24, 16, tzinfo=UTC)
    assert d.parse_timestamp("2026-10-20T02:24:15.072385Z").microsecond == 72385
    assert d.parse_timestamp("2026-10-20T02:24:15.5Z").microsecond == 500000
    assert d.parse_timestamp("2026-10-20T02:24:15.072385123Z").microsecond == 72385
    assert d.parse_timestamp("2026-10-20T07:54:16+05:30") == dt.datetime(2026, 10, 20, 2, 24, 16, tzinfo=UTC)
    assert d.parse_timestamp("2026-10-20T00:00:00-0800") == dt.datetime(2026, 10, 20, 8, 0, tzinfo=UTC)
    assert d.parse_timestamp("2026-10-20 02:24:16") == dt.datetime(2026, 10, 20, 2, 24, 16, tzinfo=UTC)
    assert d.parse_timestamp("2026-10-20T02:24") == dt.datetime(2026, 10, 20, 2, 24, tzinfo=UTC)
    assert d.parse_timestamp("7 days") is None


def test_bare_date_is_the_end_of_that_day_like_uv():
    ist = dt.timezone(dt.timedelta(hours=5, minutes=30))
    # uv turned 2025-06-01 into 2025-06-01T18:30:00Z on an IST machine
    assert d.parse_timestamp("2025-06-01", ist) == dt.datetime(2025, 6, 1, 18, 30, tzinfo=UTC)
    assert d.parse_timestamp("2025-06-01", UTC) == dt.datetime(2025, 6, 2, tzinfo=UTC)


def test_invalid_calendar_date():
    with pytest.raises(ConfigError, match="invalid timestamp"):
        d.parse_timestamp("2026-13-45T00:00:00Z")


def test_resolve_kinds():
    assert d.resolve("7 days", NOW) == ("duration", NOW - dt.timedelta(days=7), dt.timedelta(days=7))
    kind, inst, span = d.resolve("2026-10-20T02:24:16Z", NOW)
    assert (kind, span) == ("timestamp", None) and inst.day == 20
    assert d.resolve(False, NOW) == ("disabled", None, None)
    # TOML native datetimes (unquoted values) and dates
    assert d.resolve(dt.datetime(2026, 10, 20, 2, 24, 16), NOW)[1] == dt.datetime(2026, 10, 20, 2, 24, 16, tzinfo=UTC)
    assert d.resolve(dt.date(2026, 10, 20), NOW, UTC)[1] == dt.datetime(2026, 10, 21, tzinfo=UTC)


@pytest.mark.parametrize("bad", ["whenever", True, 7, None, ["7 days"]])
def test_resolve_rejects_garbage(bad):
    with pytest.raises(ConfigError):
        d.resolve(bad, NOW)


def test_ceil_second_is_strictly_after():
    t = dt.datetime(2026, 10, 20, 2, 24, 15, 72385, tzinfo=UTC)
    assert d.format_ts(d.ceil_second(t)) == "2026-10-20T02:24:16Z"
    exact = dt.datetime(2026, 10, 20, 2, 24, 15, tzinfo=UTC)
    assert d.format_ts(d.ceil_second(exact)) == "2026-10-20T02:24:16Z"   # never equal to the upload time


def test_format_span():
    assert d.format_span(dt.timedelta(days=7)) == "7d"
    assert d.format_span(dt.timedelta(hours=36)) == "1d12h"
    assert d.format_span(dt.timedelta(0)) == "0s"
