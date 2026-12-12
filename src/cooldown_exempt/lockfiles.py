"""Read pinned dependencies from uv.lock and requirements.txt files."""
import re
from pathlib import Path
from typing import List, Tuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from ._toml import load_toml
from .errors import ConfigError
from .models import Dependency, Skipped
from .names import normalize

PYPI_HOSTS = ("https://pypi.org/", "http://pypi.org/", "https://pypi.python.org/", "https://files.pythonhosted.org/")


def is_pypi_registry(url: str) -> bool:
    return any(url.startswith(h) for h in PYPI_HOSTS)


def _lock_lines(text: str):
    """Map (normalised name) -> line number of its [[package]] name entry (first one wins per version)."""
    lines = {}
    name = None
    for i, line in enumerate(text.splitlines(), 1):
        if line.startswith("[[package]]"):
            name = None
        m = re.match(r'^name = "([^"]+)"', line)
        if m:
            name = m.group(1)
            lines.setdefault(normalize(name), i)
    return lines


def parse_uv_lock(path) -> Tuple[List[Dependency], List[Skipped], dict]:
    """Return (dependencies, skipped, [options] table). Only PyPI registry packages are returned."""
    path = Path(path)
    data = load_toml(path)
    pkgs = data.get("package")
    if pkgs is None:
        pkgs = []
    if not isinstance(pkgs, list):
        raise ConfigError("%s: 'package' is not an array of tables; is this a uv.lock?" % path)
    if not pkgs and "version" not in data:
        raise ConfigError("%s does not look like a uv.lock (no 'version' and no [[package]] entries)" % path)
    try:
        lines = _lock_lines(path.read_text(encoding="utf-8"))
    except OSError:
        lines = {}
    deps, skipped, seen = [], [], set()
    for p in pkgs:
        name = p.get("name")
        if not name:
            continue
        src = p.get("source") or {}
        version = p.get("version")
        if "registry" not in src:
            kind = next(iter(src), "unknown")
            skipped.append(Skipped(name, "source is %s, not a registry" % kind))
            continue
        if not version:
            skipped.append(Skipped(name, "no locked version"))
            continue
        if not is_pypi_registry(str(src["registry"])):
            skipped.append(Skipped(name, "registry %s is not PyPI (OSV matches PyPI names only)" % src["registry"]))
            continue
        key = (normalize(name), version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(Dependency(name, version, str(path), lines.get(normalize(name), 1)))
    options = data.get("options")
    return deps, skipped, options if isinstance(options, dict) else {}


def _logical_lines(text: str):
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield start, buf
        buf = ""
    if buf:
        yield start, buf


def _strip_comment(line: str) -> str:
    if line.lstrip().startswith("#"):
        return ""
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


def parse_requirements(path, _seen=None) -> Tuple[List[Dependency], List[Skipped]]:
    """Pinned 'name==version' lines (also in -r includes). Everything else is reported as skipped."""
    path = Path(path)
    _seen = _seen if _seen is not None else set()
    real = path.resolve()
    if real in _seen:
        return [], []
    _seen.add(real)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError("file not found: %s" % path) from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("cannot read %s: %s" % (path, exc)) from None
    deps: List[Dependency] = []
    skipped: List[Skipped] = []
    for lineno, line in _logical_lines(text):
        line = _strip_comment(line)
        if not line:
            continue
        m = re.match(r"^(?:-r|--requirement)(?:\s+|=)(\S+)", line)
        if m:
            inc = (path.parent / m.group(1)).resolve() if not m.group(1).startswith(("http://", "https://")) else None
            if inc is None:
                skipped.append(Skipped(m.group(1), "remote -r include"))
                continue
            d2, s2 = parse_requirements(inc, _seen)
            deps.extend(d2)
            skipped.extend(s2)
            continue
        if line.startswith("-"):
            continue  # -c, --index-url, --hash-only options, -e ...
        # drop trailing per-requirement options such as --hash=sha256:...
        spec = re.split(r"\s+--[a-z-]+", line, maxsplit=1)[0].strip()
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            skipped.append(Skipped(spec[:60], "not a valid requirement line"))
            continue
        if req.url:
            skipped.append(Skipped(req.name, "direct URL requirement"))
            continue
        pins = [s for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
        if len(pins) != 1 or len(list(req.specifier)) != 1:
            skipped.append(Skipped(req.name, "not pinned with == (use a compiled requirements file)"))
            continue
        version = pins[0].version
        try:
            Version(version)
        except InvalidVersion:
            skipped.append(Skipped(req.name, "version %r is not PEP 440" % version))
            continue
        deps.append(Dependency(req.name, version, str(path), lineno))
    # de-duplicate (same package pinned twice via includes)
    uniq, seen = [], set()
    for d in deps:
        k = (normalize(d.name), d.version)
        if k not in seen:
            seen.add(k)
            uniq.append(d)
    return uniq, skipped
