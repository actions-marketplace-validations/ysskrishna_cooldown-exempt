"""The core: which vulnerable locked packages have a fix that the cooldown hides?"""
import datetime as dt
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from packaging.version import InvalidVersion, Version

from . import durations
from .config import Cooldown
from .errors import NetworkError
from .models import Dependency, Finding, PackageResult, Report, Skipped, StaleEntry
from .names import normalize
from .osv import Osv
from .pypi import PackageNotFound, PyPI, Release

STATUS_ORDER = {"blocked": 0, "unverified": 1, "exempted": 2, "available": 3, "no-fix": 4}


@dataclass
class Options:
    allow_prereleases: bool = False
    ignore: Set[str] = field(default_factory=set)       # advisory ids / aliases (upper-case)
    check_target: bool = True                            # ask OSV whether the target version is itself affected
    fresh_hours: float = 24.0                            # warn when the fix is younger than this


@dataclass
class Interval:
    start: Version
    end: Optional[Version]       # None = open ended
    inclusive: bool              # end is last_affected
    fixed: bool                  # end is a 'fixed' event
    end_raw: Optional[str] = None

    def contains(self, v: Version) -> bool:
        if v < self.start:
            return False
        if self.end is None:
            return True
        return v <= self.end if self.inclusive else v < self.end


def _version(text):
    try:
        return Version(str(text))
    except InvalidVersion:
        return None


def affected_intervals(vuln: dict, norm_name: str) -> Tuple[List[Interval], Set[str]]:
    """Version intervals (from ECOSYSTEM / SEMVER ranges) plus explicit version strings for the package."""
    intervals: List[Interval] = []
    explicit: Set[str] = set()
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if not str(pkg.get("ecosystem", "PyPI")).startswith("PyPI") or normalize(pkg.get("name", "")) != norm_name:
            continue
        explicit.update(str(v) for v in aff.get("versions", []) or [])
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            events = []
            for ev in rng.get("events", []) or []:
                for kind in ("introduced", "fixed", "last_affected"):
                    if kind in ev:
                        v = Version("0") if str(ev[kind]) == "0" else _version(ev[kind])
                        if v is not None:
                            events.append((v, kind, str(ev[kind])))
            # at the same version, close an interval before opening the next one
            events.sort(key=lambda e: (e[0], 1 if e[1] == "introduced" else 0))
            start = None
            for v, kind, raw in events:
                if kind == "introduced":
                    if start is None:
                        start = v
                elif kind == "fixed":
                    intervals.append(Interval(start if start is not None else Version("0"), v, False, True, raw))
                    start = None
                else:
                    intervals.append(Interval(start if start is not None else Version("0"), v, True, False, raw))
                    start = None
            if start is not None:
                intervals.append(Interval(start, None, False, False))
    return intervals, explicit


def fix_event_for(vuln: dict, norm_name: str, locked: Version) -> Tuple[Optional[str], str]:
    """The version the advisory says fixes 'locked'. Returns (fixed version string or None, note)."""
    intervals, explicit = affected_intervals(vuln, norm_name)
    for iv in intervals:
        if iv.contains(locked):
            if iv.fixed:
                return iv.end_raw, ""
            if iv.end is None:
                return None, "advisory has no fixed version (still affected in every later release)"
            return None, "advisory only names a last affected version (%s), no fixed release" % iv.end_raw
    # not in any interval: the advisory probably lists versions explicitly; use the lowest fix above locked
    later = sorted((iv.end, iv.end_raw) for iv in intervals if iv.fixed and iv.end > locked)
    if later:
        return later[0][1], ""
    return None, "advisory has no fixed version for this release"


def pick_release(releases: Dict[str, Release], fix_event: str, intervals: List[Interval],
                 allow_pre: bool) -> Tuple[Optional[Release], str]:
    """Smallest real, non-yanked release >= the advisory's fixed version that is not itself affected."""
    f = _version(fix_event)
    if f is None:
        return None, "fixed version %r is not a PEP 440 version" % fix_event
    notes = []
    for rel in sorted(releases.values(), key=lambda r: r.version):
        if rel.version < f:
            continue
        if rel.version.is_prerelease and not allow_pre:
            if rel.version == f:
                notes.append("fix %s is a pre-release; skipped (use --allow-prereleases)" % fix_event)
            continue
        if rel.yanked:
            notes.append("%s is yanked; skipped" % rel.raw)
            continue
        if any(iv.contains(rel.version) for iv in intervals):
            continue
        return rel, "; ".join(notes)
    return None, ("; ".join(notes) + "; " if notes else "") + "no usable release >= %s on PyPI" % fix_event


def _worst(statuses):
    return min(statuses, key=lambda s: STATUS_ORDER[s]) if statuses else "available"


def analyse(deps: List[Dependency], skipped: List[Skipped], cooldown: Cooldown, osv: Osv, pypi: PyPI,
            now: dt.datetime, input_kind: str, input_file: str, options: Optional[Options] = None) -> Report:
    options = options or Options()
    report = Report(now=now, input_kind=input_kind, input_file=input_file,
                    cooldown_description=cooldown.describe(), cooldown_configured=cooldown.configured,
                    checked=len(deps), skipped=list(skipped), notes=list(cooldown.notes))
    for ex in cooldown.exemptions.values():
        if ex.kind == "disabled":
            report.unbounded.append(ex.key)
    if not cooldown.configured:
        report.notes.append("No exclude-newer is configured, so no release is being hidden. Nothing to exempt.")
        return report
    _stale(report, cooldown)
    if not deps:
        return report

    ids_per_dep = osv.query_batch(deps)          # NetworkError propagates: nothing can be verified
    all_ids = [i for ids in ids_per_dep for i in ids]
    details = osv.get_vulns(all_ids)
    failed_ids = {e.split(":", 1)[0] for e in getattr(osv, "failed", [])}
    report.errors.extend("advisory %s" % e for e in getattr(osv, "failed", []))

    withdrawn = 0
    work: List[Tuple[Dependency, List[dict]]] = []
    unverified_pkgs = {}
    for dep, ids in zip(deps, ids_per_dep):
        vulns = []
        for vid in ids:
            v = details.get(vid)
            if v is None:
                if vid in failed_ids:
                    unverified_pkgs.setdefault((dep.name, dep.version, dep.line, dep.source_file), []).append(vid)
                continue
            if v.get("withdrawn"):
                withdrawn += 1
                continue
            names = {vid.upper()} | {a.upper() for a in v.get("aliases", []) or []}
            if names & options.ignore:
                continue
            vulns.append(v)
        if vulns:
            work.append((dep, vulns))
    if withdrawn:
        report.notes.append("%d withdrawn advisor%s ignored" % (withdrawn, "y" if withdrawn == 1 else "ies"))

    errs = pypi.prefetch([normalize(d.name) for d, _ in work])
    targets: List[PackageResult] = []
    for dep, vulns in work:
        norm = normalize(dep.name)
        pr = PackageResult(package=norm, display=dep.name, locked=dep.version, line=dep.line, source_file=dep.source_file)
        report.packages.append(pr)
        if errs.get(norm):
            pr.status = "unverified"
            pr.warnings.append("could not read PyPI release data: %s" % errs[norm])
            report.errors.append("%s: %s" % (dep.name, errs[norm]))
            for v in vulns:
                pr.findings.append(Finding(dep.name, dep.version, v.get("id", "?"), v.get("aliases", []) or [],
                                           (v.get("summary") or "")[:140], None, None, None, "unverified", "PyPI unreachable"))
            continue
        _package(pr, dep, vulns, pypi.releases(norm), cooldown, now, options)
        if pr.target_version:
            targets.append(pr)
    for (name, version, line, source_file), ids in unverified_pkgs.items():
        norm = normalize(name)
        if not any(p.package == norm for p in report.packages):
            report.packages.append(PackageResult(norm, name, version, status="unverified", line=line,
                                                 source_file=source_file,
                                                 warnings=["advisories %s could not be fetched" % ", ".join(ids)]))
    if options.check_target and targets:
        _residual(report, targets, osv)
    report.packages.sort(key=lambda p: (STATUS_ORDER[p.status], p.package))
    return report


def _package(pr: PackageResult, dep: Dependency, vulns: List[dict], releases: Dict[str, Release],
             cooldown: Cooldown, now: dt.datetime, options: Options):
    norm = pr.package
    locked = _version(dep.version)
    allow_pre = options.allow_prereleases or bool(locked and locked.is_prerelease)
    ex = cooldown.exemptions.get(norm)
    if ex is None:
        cutoff = cooldown.instant
    elif ex.kind == "disabled":
        cutoff = None                       # cooldown switched off for this package
    else:
        cutoff = ex.instant
    pr.effective_cutoff = cutoff
    pr.existing = None if ex is None else ("false" if ex.kind == "disabled" else str(ex.raw))
    if locked is None:
        pr.status = "unverified"
        pr.warnings.append("locked version %r is not PEP 440" % dep.version)
        return
    best: Optional[Release] = None
    for group in _group_aliases(vulns):
        candidates = []   # one finding per member of the alias group; keep the most demanding fix
        for v in group:
            vid = v.get("id", "?")
            intervals, _ = affected_intervals(v, norm)
            event, note = fix_event_for(v, norm, locked)
            fnd = Finding(dep.name, dep.version, vid, [], (v.get("summary") or "").strip().replace("\n", " ")[:140],
                          event, None, None, "no-fix", note)
            rel = None
            if event:
                rel, rnote = pick_release(releases, event, intervals, allow_pre)
                if rel is None:
                    fnd.note = rnote
                else:
                    fnd.fix_version, fnd.fix_uploaded, fnd.note = rel.raw, rel.last_upload, rnote
                    fnd.status = _finding_status(rel.last_upload, cutoff, cooldown, ex)
            candidates.append((fnd, rel))
        with_fix = [c for c in candidates if c[1] is not None]
        fnd, rel = max(with_fix, key=lambda c: c[1].version) if with_fix else candidates[0]
        ids = []
        for v in group:
            for x in [v.get("id", "?")] + list(v.get("aliases", []) or []):
                if x != fnd.advisory and x not in ids:
                    ids.append(x)
        fnd.aliases = ids
        if rel is not None and (best is None or rel.version > best.version):
            best = rel
        pr.findings.append(fnd)
    if best is None:
        pr.status = "no-fix"
        return
    pr.target_version, pr.target_uploaded = best.raw, best.last_upload
    pr.status = _finding_status(best.last_upload, cutoff, cooldown, ex)
    pr.fresh_hours = max(0.0, (now - best.last_upload).total_seconds() / 3600.0)
    if pr.status == "blocked":
        pr.exemption_value = durations.format_ts(durations.ceil_second(best.last_upload))
        pr.action = "update" if ex is not None else "add"
        if pr.fresh_hours < options.fresh_hours:
            pr.warnings.append("the fix is only %.0f h old: read its release before exempting it" % pr.fresh_hours)
    fixes = sorted({f.fix_version for f in pr.findings if f.fix_version}, key=lambda s: Version(s))
    if len(fixes) > 1:
        pr.warnings.append("advisories need different fixed versions (%s); the target is the newest" % ", ".join(fixes))
    if ex is not None and ex.kind == "disabled":
        pr.warnings.append("this package has exclude-newer-package = false: the cooldown is off for every future release")


def _group_aliases(vulns: List[dict]) -> List[List[dict]]:
    """Group advisories that are the same issue under different ids (GHSA / PYSEC / CVE aliases)."""
    parent = list(range(len(vulns)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner = {}
    for i, v in enumerate(vulns):
        for x in [v.get("id", "?")] + list(v.get("aliases", []) or []):
            if x in owner:
                parent[find(i)] = find(owner[x])
            else:
                owner[x] = i
    groups = {}
    for i, v in enumerate(vulns):
        groups.setdefault(find(i), []).append(v)
    pref = lambda v: (0 if str(v.get("id", "")).startswith("GHSA") else 1, str(v.get("id", "")))
    return [sorted(g, key=pref) for g in groups.values()]


def _finding_status(uploaded, cutoff, cooldown: Cooldown, ex) -> str:
    if cutoff is not None and uploaded > cutoff:
        return "blocked"
    if ex is not None and (ex.kind == "disabled" or (cooldown.instant is not None and uploaded > cooldown.instant)):
        return "exempted"
    return "available"


def _residual(report: Report, targets: List[PackageResult], osv: Osv):
    deps = [Dependency(t.display, t.target_version) for t in targets]
    try:
        ids = osv.query_batch(deps)
    except NetworkError as exc:
        report.notes.append("could not check whether the proposed versions are themselves affected: %s" % exc)
        return
    for t, found in zip(targets, ids):
        known = {f.advisory for f in t.findings}
        new = [i for i in found if i not in known]
        if new:
            t.residual = new
            t.warnings.append("%s %s is itself listed in %s" % (t.display, t.target_version, ", ".join(new[:5])))


def _stale(report: Report, cooldown: Cooldown):
    if cooldown.instant is None:
        return
    for ex in cooldown.exemptions.values():
        if ex.kind == "timestamp" and ex.instant is not None and ex.instant <= cooldown.instant:
            report.stale.append(StaleEntry(
                ex.key, str(ex.raw),
                "older than the global cutoff (%s): it now hides everything newer than %s for this package, "
                "which is stricter than your cooldown" % (durations.format_ts(cooldown.instant), durations.format_ts(ex.instant))))
