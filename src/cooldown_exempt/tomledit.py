"""Minimal, comment-preserving edits of exclude-newer-package in pyproject.toml / uv.toml.

Handled: an existing [tool.uv.exclude-newer-package] (or [exclude-newer-package]) table, a
single-line inline table, or no entry at all (a new table is appended). Anything else (for
example a multi-line inline table or dotted keys) is refused rather than guessed at. The result
is always re-parsed and compared with what was intended before it is returned.
"""
import re
from typing import Dict, List, Optional, Tuple

from ._toml import _toml, load_toml  # noqa: F401
from .errors import ConfigError
from .names import normalize

_BARE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEADER = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$")
_ENTRY = re.compile(r'^(\s*)(?:"([^"]+)"|([A-Za-z0-9_.-]+))\s*=\s*(.*)$')


def quote_key(key: str) -> str:
    return key if _BARE.match(key) else '"%s"' % key


def _header_name(line: str) -> Optional[str]:
    m = _HEADER.match(line)
    return re.sub(r"\s+", "", m.group(1)) if m else None


def _scope(layout: str) -> Tuple[str, str]:
    """(table header for exemptions, parent table header or '' for top level)"""
    return ("tool.uv.exclude-newer-package", "tool.uv") if layout == "pyproject" else ("exclude-newer-package", "")


def _current(text_or_data, layout) -> Dict[str, str]:
    data = text_or_data
    section = data if layout == "uv.toml" else data.get("tool", {}).get("uv", {})
    table = section.get("exclude-newer-package", {}) if isinstance(section, dict) else {}
    return {normalize(k): v for k, v in table.items()} if isinstance(table, dict) else {}


def apply(text: str, layout: str, set_entries: List[Tuple[str, str, str]], remove: List[str]) -> str:
    """set_entries: (package key, timestamp value, comment). remove: package keys. Returns the new text."""
    header, parent = _scope(layout)
    try:
        before = _toml.loads(text)
    except _toml.TOMLDecodeError as exc:
        raise ConfigError("cannot edit: the file is not valid TOML for this tool (%s)" % exc) from None
    expected = _current(before, layout)
    for key in remove:
        expected.pop(normalize(key), None)
    for key, value, _ in set_entries:
        expected[normalize(key)] = value

    lines = text.split("\n")
    # locate the table form
    start = next((i for i, l in enumerate(lines) if _header_name(l) == header), None)
    if start is not None:
        end = next((i for i in range(start + 1, len(lines)) if _HEADER.match(lines[i])), len(lines))
        body = list(range(start + 1, end))
        found = {}
        for i in body:
            m = _ENTRY.match(lines[i])
            if m and not lines[i].lstrip().startswith("#"):
                found[normalize(m.group(2) or m.group(3))] = i
        for key in remove:
            if normalize(key) in found:
                lines[found[normalize(key)]] = None
        appended = []
        for key, value, comment in set_entries:
            n = normalize(key)
            tail = ("  # " + comment) if comment else ""
            if n in found and lines[found[n]] is not None:
                m = _ENTRY.match(lines[found[n]])
                spelled = m.group(2) or m.group(3)
                lines[found[n]] = '%s%s = "%s"%s' % (m.group(1), quote_key(spelled), value, tail)
            else:
                appended.append('%s = "%s"%s' % (quote_key(key), value, tail))
        last = max([i for i in body if lines[i] is not None and lines[i].strip()] + [start])
        new = [l for l in lines[:last + 1] + appended + lines[last + 1:] if l is not None]
        out = "\n".join(new)
    else:
        inline_idx = _find_inline(lines, parent)
        if inline_idx is not None:
            line = lines[inline_idx]
            m = re.match(r"^(\s*exclude-newer-package\s*=\s*)\{(.*)\}\s*(#.*)?$", line)
            if not m:
                raise ConfigError("exclude-newer-package is a multi-line or dotted entry; edit it by hand")
            current = _toml.loads("x = {%s}" % m.group(2))["x"]
            keymap = {normalize(k): k for k in current}
            for key in remove:
                current.pop(keymap.get(normalize(key), key), None)
            for key, value, _ in set_entries:
                current[keymap.get(normalize(key), key)] = value
            parts = []
            for k, v in current.items():
                parts.append("%s = %s" % (quote_key(k), "false" if v is False else '"%s"' % v))
            lines[inline_idx] = "%s{ %s }%s" % (m.group(1), ", ".join(parts), ("  " + m.group(3)) if m.group(3) else "")
            out = "\n".join(lines)
        else:
            if not set_entries:
                return text
            if re.search(r"^\s*exclude-newer-package\s*\.", text, re.M) or re.search(r"^\s*exclude-newer-package\s*=\s*\{[^}\n]*$", text, re.M):
                raise ConfigError("exclude-newer-package is written in a form this tool will not edit; add the entries by hand")
            add = ["", "[%s]" % header]
            for key, value, comment in set_entries:
                add.append('%s = "%s"%s' % (quote_key(key), value, ("  # " + comment) if comment else ""))
            body = text if text.endswith("\n") or not text else text + "\n"
            out = body.rstrip("\n") + "\n" + "\n".join(add) + "\n"
    try:
        after = _toml.loads(out)
    except _toml.TOMLDecodeError as exc:
        raise ConfigError("refusing to write: the edit would produce invalid TOML (%s)" % exc) from None
    if _current(after, layout) != expected:
        raise ConfigError("refusing to write: could not apply the edit safely; add the entries by hand")
    return out


def _find_inline(lines: List[str], parent: str) -> Optional[int]:
    """Index of an 'exclude-newer-package = {' line that belongs to the parent table (top level for uv.toml)."""
    current = ""
    for i, line in enumerate(lines):
        h = _header_name(line)
        if h is not None:
            current = h
            continue
        if re.match(r"^\s*exclude-newer-package\s*=", line) and current == parent:
            return i
    return None
