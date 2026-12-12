"""Read the dependency-cooldown settings the way uv does.

Precedence for the global cutoff:  --cooldown flag  >  uv.toml / pyproject.toml [tool.uv]
>  the options recorded in uv.lock. A uv.toml next to pyproject.toml wins over [tool.uv],
as in uv. For requirements.txt input, [pip] exclude-newer is preferred (that is what
'uv pip compile' reads).

A per-package entry REPLACES the global cutoff for that package (checked against uv 0.13.8):
an old entry is therefore stricter than the global cooldown and freezes the package.
"""
import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

from . import durations
from ._toml import load_toml
from .errors import ConfigError
from .names import normalize

UTC = dt.timezone.utc


@dataclass
class Exemption:
    key: str                      # as spelled in the file
    raw: Any                      # original value (str / False)
    kind: str                     # timestamp | duration | disabled
    instant: Optional[dt.datetime]
    span: Optional[dt.timedelta] = None


@dataclass
class Cooldown:
    kind: Optional[str] = None            # timestamp | duration | None (not configured)
    raw: Optional[str] = None
    instant: Optional[dt.datetime] = None  # packages uploaded after this are hidden
    span: Optional[dt.timedelta] = None
    source: str = "not configured"
    exemptions: Dict[str, Exemption] = field(default_factory=dict)  # by normalised name
    config_path: Optional[Path] = None
    layout: Optional[str] = None           # 'pyproject' | 'uv.toml' | None
    notes: list = field(default_factory=list)

    @property
    def configured(self) -> bool:
        return self.kind is not None

    def describe(self) -> str:
        if not self.configured:
            return "no cooldown configured"
        if self.kind == "duration":
            return "%s (%s) -> cutoff %s" % (self.raw, durations.format_span(self.span), durations.format_ts(self.instant))
        return "cutoff %s" % durations.format_ts(self.instant)


def _section(data, layout):
    if layout == "uv.toml":
        return data
    tool = data.get("tool", {})
    section = tool.get("uv", {}) if isinstance(tool, dict) else {}
    return section if isinstance(section, dict) else {}


def find_config(project_dir: Path, explicit: Optional[Path] = None):
    """Return (path, layout) or (None, None)."""
    if explicit:
        explicit = Path(explicit)
        if not explicit.is_file():
            raise ConfigError("config file not found: %s" % explicit)
        return explicit, ("pyproject" if explicit.name == "pyproject.toml" else "uv.toml")
    uv_toml = project_dir / "uv.toml"
    if uv_toml.is_file():
        return uv_toml, "uv.toml"
    pp = project_dir / "pyproject.toml"
    if pp.is_file():
        return pp, "pyproject"
    return None, None


def _parse_exemptions(table, now, tz, where, into):
    if table is None:
        return
    if not isinstance(table, dict):
        raise ConfigError("%s: exclude-newer-package must be a table of package = timestamp | duration | false" % where)
    for key, value in table.items():
        try:
            kind, instant, span = durations.resolve(value, now, tz)
        except ConfigError as exc:
            raise ConfigError("%s: exclude-newer-package.%s: %s" % (where, key, exc)) from None
        into[normalize(key)] = Exemption(key=key, raw=value, kind=kind, instant=instant, span=span)


def load_cooldown(
    project_dir,
    now: dt.datetime,
    config_path=None,
    override: Optional[str] = None,
    requirements_mode: bool = False,
    lock_options: Optional[dict] = None,
    tz=None,
) -> Cooldown:
    project_dir = Path(project_dir)
    cd = Cooldown()
    path, layout = find_config(project_dir, Path(config_path) if config_path else None)
    cd.config_path, cd.layout = path, layout
    raw_global = None
    where = None
    if path is not None:
        data = load_toml(path)
        section = _section(data, layout)
        sibling = project_dir / "pyproject.toml"
        if layout == "uv.toml" and not config_path and sibling.is_file():
            try:
                if "uv" in (load_toml(sibling).get("tool") or {}):
                    cd.notes.append("uv.toml exists, so uv ignores [tool.uv] in pyproject.toml")
            except ConfigError:
                pass
        prefix = "[tool.uv]" if layout == "pyproject" else "(top level)"
        pip = section.get("pip") if requirements_mode else None
        pip = pip if isinstance(pip, dict) else {}
        if "exclude-newer" in pip:
            raw_global, where = pip["exclude-newer"], "%s %s [pip] exclude-newer" % (path.name, prefix)
        elif "exclude-newer" in section:
            raw_global, where = section["exclude-newer"], "%s %s exclude-newer" % (path.name, prefix)
        _parse_exemptions(section.get("exclude-newer-package"), now, tz, str(path), cd.exemptions)
        if requirements_mode:
            _parse_exemptions(pip.get("exclude-newer-package"), now, tz, str(path), cd.exemptions)
    if override is not None:
        raw_global, where = override, "--cooldown"
    if raw_global is None and lock_options:
        span = lock_options.get("exclude-newer-span")
        stamp = lock_options.get("exclude-newer")
        if span:
            raw_global, where = span, "uv.lock [options] exclude-newer-span"
        elif isinstance(stamp, str) and not stamp.startswith("0001-"):
            raw_global, where = stamp, "uv.lock [options] exclude-newer"
        for pkg, value in (lock_options.get("exclude-newer-package") or {}).items():
            if normalize(pkg) in cd.exemptions:
                continue
            if isinstance(value, dict):  # uv writes { timestamp = ..., span = ... } for relative values
                value = value.get("span") or value.get("timestamp")
            try:
                kind, instant, span_ = durations.resolve(value, now, tz)
            except ConfigError:
                continue
            cd.exemptions[normalize(pkg)] = Exemption(pkg, value, kind, instant, span_)
    if raw_global is not None:
        try:
            kind, instant, span = durations.resolve(raw_global, now, tz)
        except ConfigError as exc:
            raise ConfigError("%s: %s" % (where, exc)) from None
        if kind == "disabled":
            raise ConfigError("%s: a global exclude-newer of false is not valid" % where)
        cd.kind, cd.raw, cd.instant, cd.span, cd.source = kind, str(raw_global), instant, span, where
    return cd
