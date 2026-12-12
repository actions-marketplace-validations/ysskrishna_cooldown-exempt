"""Command line interface.

Exit codes
  0  nothing to do (or --fail-on never / --exit-zero)
  1  a security fix is hidden by the cooldown (or another condition chosen with --fail-on)
  2  bad input: unreadable file, invalid duration, missing lockfile, unsafe --write
  3  could not check everything (OSV / PyPI unreachable) and nothing worse was found
"""
import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, durations, render, tomledit
from .analysis import Options, analyse
from .client import Client, UrllibClient
from .config import load_cooldown
from .errors import ConfigError, CooldownExemptError, NetworkError
from .lockfiles import parse_requirements, parse_uv_lock
from .osv import OSV_URL, Osv
from .pypi import PYPI_URL, PyPI

UTC = dt.timezone.utc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cooldown-exempt",
        description="Find security fixes that your uv dependency cooldown (exclude-newer) is hiding, and "
                    "propose the narrowest exclude-newer-package exemption for each. Never changes anything "
                    "unless you pass --write.",
        epilog="Exit codes: 0 ok, 1 blocked fix found, 2 bad input, 3 could not verify everything.")
    p.add_argument("path", nargs="?", default=".", help="project directory (reads uv.lock, else requirements.txt), or a uv.lock / requirements file")
    p.add_argument("--lock", help="path to uv.lock")
    p.add_argument("--requirements", help="path to a pinned requirements.txt (as written by uv pip compile)")
    p.add_argument("--config", help="pyproject.toml or uv.toml holding the cooldown (default: ./uv.toml, else ./pyproject.toml)")
    p.add_argument("--cooldown", help="override the global cooldown, e.g. '7 days' or 2026-10-15T00:00:00Z")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif", "toml"], default="text", help="what to print on stdout")
    p.add_argument("--json-out", metavar="FILE", help="also write the JSON report to FILE")
    p.add_argument("--sarif-out", metavar="FILE", help="also write a SARIF 2.1.0 report to FILE")
    p.add_argument("--markdown-out", metavar="FILE", help="also write a Markdown summary (for GITHUB_STEP_SUMMARY) to FILE")
    p.add_argument("--github-annotations", action="store_true", help="also print ::error / ::warning workflow commands")
    p.add_argument("--fail-on", choices=["blocked", "fixable", "any", "never"], default="blocked",
                   help="exit 1 when: blocked = a fix is hidden by the cooldown (default); fixable = any vulnerable package "
                        "that has a fix; any = any vulnerable package; never")
    p.add_argument("--exit-zero", action="store_true", help="always exit 0 (same as --fail-on never plus --allow-errors)")
    p.add_argument("--allow-errors", action="store_true", help="exit 0 even if OSV or PyPI could not be reached for some packages")
    p.add_argument("--require-cooldown", action="store_true", help="exit 2 if no exclude-newer is configured (default: report and exit 0)")
    p.add_argument("--write", action="store_true", help="add or update the exemptions in the config file that holds your cooldown")
    p.add_argument("--prune", action="store_true", help="with --write: also remove timestamp exemptions older than the global cutoff")
    p.add_argument("--allow-prereleases", action="store_true", help="accept a pre-release as the fixed version")
    p.add_argument("--ignore", action="append", default=[], metavar="ID", help="ignore an advisory id or alias (GHSA/CVE/PYSEC); repeatable")
    p.add_argument("--no-target-check", action="store_true", help="skip asking OSV whether the proposed version is itself affected")
    p.add_argument("--timeout", type=float, default=20.0, help="seconds per HTTP request (default 20)")
    p.add_argument("--retries", type=int, default=2, help="retries per request on timeouts, 429 and 5xx (default 2)")
    p.add_argument("--osv-url", default=OSV_URL, help=argparse.SUPPRESS)
    p.add_argument("--pypi-url", default=PYPI_URL, help=argparse.SUPPRESS)
    p.add_argument("--now", help="pretend the current time is this ISO timestamp (reproducible runs and tests)")
    p.add_argument("--version", action="version", version="cooldown-exempt " + __version__)
    return p


def _resolve_input(args):
    """Return (kind, path, project_dir)."""
    if args.lock and args.requirements:
        raise ConfigError("pass either --lock or --requirements, not both")
    if args.lock:
        pth = Path(args.lock)
        return "uv.lock", pth, pth.resolve().parent
    if args.requirements:
        pth = Path(args.requirements)
        return "requirements", pth, pth.resolve().parent
    target = Path(args.path)
    if target.is_dir():
        for name, kind in (("uv.lock", "uv.lock"), ("requirements.txt", "requirements")):
            if (target / name).is_file():
                return kind, target / name, target.resolve()
        raise ConfigError("no uv.lock or requirements.txt in %s (pass --lock / --requirements)" % target)
    if target.is_file():
        kind = "uv.lock" if (target.suffix == ".lock" or target.name == "uv.lock") else "requirements"
        return kind, target, target.resolve().parent
    raise ConfigError("not found: %s" % target)


def _parse_now(text: Optional[str]) -> dt.datetime:
    if not text:
        return dt.datetime.now(UTC)
    ts = durations.parse_timestamp(text)
    if ts is None:
        raise ConfigError("--now must be an ISO timestamp, got %r" % text)
    return ts


def _write_file(path: str, text: str):
    try:
        Path(path).write_text(text, encoding="utf-8")
    except OSError as exc:
        raise ConfigError("cannot write %s: %s" % (path, exc)) from None


def _exit_code(report, args) -> int:
    if args.exit_zero:
        return 0
    packages = report.packages
    hit = {
        "blocked": [p for p in packages if p.status == "blocked"],
        "fixable": [p for p in packages if p.status in ("blocked", "exempted", "available")],
        "any": [p for p in packages if p.status != "unverified"],
        "never": [],
    }[args.fail_on]
    if hit:
        return 1
    incomplete = bool(report.errors) or any(p.status == "unverified" for p in packages)
    if incomplete and not args.allow_errors:
        return 3
    return 0


def _key_for(pkg, cooldown) -> str:
    ex = cooldown.exemptions.get(pkg.package)
    return ex.key if ex else pkg.package


def _do_write(report, cooldown, args) -> str:
    if cooldown.config_path is None:
        raise ConfigError("--write needs a pyproject.toml or uv.toml next to the lockfile (or --config) to edit")
    path = Path(cooldown.config_path)
    text = path.read_text(encoding="utf-8")
    sets = [(_key_for(p, cooldown), p.exemption_value, render.comment_for(p)) for p in report.blocked]
    remove = [s.key for s in report.stale] if args.prune else []
    if not sets and not remove:
        return "nothing to write"
    new = tomledit.apply(text, cooldown.layout, sets, remove)
    if new != text:
        path.write_text(new, encoding="utf-8")
    return "wrote %d exemption(s)%s to %s" % (len(sets), (" and removed %d stale" % len(remove)) if remove else "", path)


def run(argv: Optional[List[str]] = None, client: Optional[Client] = None, stdout=None, stderr=None) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    args = build_parser().parse_args(argv)
    try:
        if args.prune and not args.write:
            raise ConfigError("--prune only works together with --write")
        now = _parse_now(args.now)
        kind, path, project_dir = _resolve_input(args)
        if kind == "uv.lock":
            deps, skipped, lock_options = parse_uv_lock(path)
        else:
            deps, skipped = parse_requirements(path)
            lock_options = {}
        cooldown = load_cooldown(project_dir, now, config_path=args.config, override=args.cooldown,
                                 requirements_mode=(kind == "requirements"), lock_options=lock_options)
        if args.require_cooldown and not cooldown.configured:
            raise ConfigError("no exclude-newer found in %s, uv.toml, pyproject.toml or the lockfile (--require-cooldown)" % (args.config or project_dir))
        http = client or UrllibClient(timeout=args.timeout, retries=args.retries)
        options = Options(allow_prereleases=args.allow_prereleases, ignore={i.upper() for i in args.ignore},
                          check_target=not args.no_target_check)
        layout = cooldown.layout or "pyproject"
        try:
            report = analyse(deps, skipped, cooldown, Osv(http, args.osv_url), PyPI(http, args.pypi_url), now, kind, str(path), options)
        except NetworkError as exc:
            err.write("cooldown-exempt: could not reach OSV: %s\n" % exc)
            if args.format == "json":
                out.write('{"tool": "cooldown-exempt", "error": %s}\n' % json.dumps(str(exc)))
            return 0 if (args.exit_zero or args.allow_errors) else 3
        printers = {"text": render.text, "json": render.json_text, "markdown": render.markdown, "sarif": lambda r, l: render.sarif(r),
                    "toml": lambda r, l: (render.snippet(r, l) + "\n") if r.blocked else ""}
        out.write(printers[args.format](report, layout))
        if args.json_out:
            _write_file(args.json_out, render.json_text(report, layout))
        if args.sarif_out:
            _write_file(args.sarif_out, render.sarif(report))
        if args.markdown_out:
            _write_file(args.markdown_out, render.markdown(report, layout))
        if args.github_annotations:
            out.write(render.annotations(report))
        if args.write:
            msg = _do_write(report, cooldown, args)
            err.write("cooldown-exempt: %s\n" % msg)
            if report.blocked and "wrote" in msg:
                for c in render.commands(report):
                    err.write("now run: %s\n" % c)
            if not args.exit_zero and report.errors and not args.allow_errors:
                return 3
            return 0
        return _exit_code(report, args)
    except ConfigError as exc:
        err.write("cooldown-exempt: error: %s\n" % exc)
        return 2
    except CooldownExemptError as exc:  # pragma: no cover - defensive
        err.write("cooldown-exempt: error: %s\n" % exc)
        return 2


def main() -> int:
    return run()
