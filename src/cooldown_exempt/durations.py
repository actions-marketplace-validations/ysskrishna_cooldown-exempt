"""Parse the values uv accepts for exclude-newer: RFC 3339 timestamps, dates, friendly
durations ("7 days", "1 week 2 days", "24 hours") and ISO 8601 durations ("P7D", "PT36H").

Calendar units (months, years) are rejected, exactly like uv does ("use days instead").
"""
import datetime as dt
import re
from typing import Optional, Tuple

from .errors import ConfigError

UTC = dt.timezone.utc

_TS = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?)?"
    r"\s*(Z|z|[+-]\d{2}:?\d{2})?$"
)

_UNITS = {
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "wk": 604800, "wks": 604800, "week": 604800, "weeks": 604800,
}
_CALENDAR = {"y", "yr", "yrs", "year", "years", "mo", "mos", "month", "months"}
_FRIENDLY_PART = re.compile(r"(\d+)\s*([A-Za-z]+)")
_ISO = re.compile(
    r"^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$", re.IGNORECASE
)


def local_tz():
    return dt.datetime.now().astimezone().tzinfo or UTC


def parse_timestamp(text, tz=None) -> Optional[dt.datetime]:
    """Return an aware datetime for a timestamp / date string, or None if it is not one.

    A bare date means the *end* of that day (start of the next day) in tz, which is what
    uv does ("2025-06-01" is recorded as the next local midnight). tz defaults to the
    machine's local zone, like uv. Timestamps without an offset are treated as UTC.
    """
    m = _TS.match(text.strip())
    if not m:
        return None
    y, mo, d, hh, mi, ss, frac, off = m.groups()
    try:
        if hh is None:
            base = dt.datetime(int(y), int(mo), int(d), tzinfo=tz or local_tz())
            return (base + dt.timedelta(days=1)).astimezone(UTC)
        micro = int((frac or "0").ljust(6, "0")[:6])
        if off and off not in ("Z", "z"):
            sign = 1 if off[0] == "+" else -1
            digits = off[1:].replace(":", "")
            delta = dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            zone = dt.timezone(sign * delta)
        else:
            zone = UTC
        return dt.datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss or 0), micro, tzinfo=zone).astimezone(UTC)
    except ValueError as exc:
        raise ConfigError("invalid timestamp %r: %s" % (text, exc)) from None


def parse_duration(text) -> Optional[dt.timedelta]:
    """Return a timedelta for a relative duration, or None when text is not a duration.

    Raises ConfigError for calendar units, which uv does not allow either.
    """
    s = text.strip()
    if not s:
        return None
    iso = _ISO.match(s)
    if iso and any(iso.groups()):
        w_, d_, h_, m_, s_ = [int(x) if x else 0 for x in iso.groups()]
        return dt.timedelta(weeks=w_, days=d_, hours=h_, minutes=m_, seconds=s_)
    if re.match(r"^P", s, re.IGNORECASE):
        raise ConfigError(
            "duration %r uses calendar units (years/months) or is malformed; use days instead, e.g. 'P30D'" % text
        )
    # friendly: "7 days", "1 week 2 days", "36h", "1d 12h", "1 day, 12 hours"
    rest = s
    total = 0
    found = False
    while rest:
        rest = rest.lstrip(" ,")
        if not rest:
            break
        m = _FRIENDLY_PART.match(rest)
        if not m:
            return None
        unit = m.group(2).lower()
        if unit in _CALENDAR:
            raise ConfigError(
                "duration %r uses %r, which uv does not allow; use days instead, e.g. '30 days'" % (text, unit)
            )
        if unit not in _UNITS:
            return None
        total += int(m.group(1)) * _UNITS[unit]
        found = True
        rest = rest[m.end():]
    return dt.timedelta(seconds=total) if found else None


def format_span(delta: dt.timedelta) -> str:
    """Compact human form: 7d, 36h, 1d12h."""
    secs = int(delta.total_seconds())
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, s = divmod(rem, 60)
    out = ""
    for val, suffix in ((days, "d"), (hours, "h"), (mins, "m"), (s, "s")):
        if val:
            out += "%d%s" % (val, suffix)
    return out or "0s"


def format_ts(when: dt.datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ceil_second(when: dt.datetime) -> dt.datetime:
    """Round up to the next whole second, always strictly after 'when' (so the file is visible)."""
    base = when.astimezone(UTC).replace(microsecond=0)
    return base + dt.timedelta(seconds=1)


def resolve(value, now: dt.datetime, tz=None) -> Tuple[str, Optional[dt.datetime], Optional[dt.timedelta]]:
    """Resolve a config value to (kind, instant, span).

    kind is 'timestamp' (fixed instant), 'duration' (instant = now - span) or 'disabled'
    (value False: cooldown switched off for that package; instant is None).
    """
    if value is False:
        return "disabled", None, None
    if isinstance(value, dt.datetime):
        inst = value if value.tzinfo else value.replace(tzinfo=UTC)
        return "timestamp", inst.astimezone(UTC), None
    if isinstance(value, dt.date):
        return "timestamp", dt.datetime(value.year, value.month, value.day, tzinfo=tz or local_tz()).astimezone(UTC) + dt.timedelta(days=1), None
    if isinstance(value, str):
        ts = parse_timestamp(value, tz)
        if ts is not None:
            return "timestamp", ts, None
        span = parse_duration(value)
        if span is not None:
            return "duration", now - span, span
        raise ConfigError("cannot understand %r: expected a timestamp like 2026-10-20T02:24:16Z or a duration like '7 days'" % value)
    raise ConfigError("cannot understand %r (type %s): expected a string, or false" % (value, type(value).__name__))
