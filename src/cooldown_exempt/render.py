"""Turn a Report into text, JSON, Markdown, SARIF, a TOML snippet and GitHub annotations."""
import json
import os
from typing import Dict, List

from . import __version__, durations
from .models import PackageResult, Report

LABEL = {"blocked": "BLOCKED", "exempted": "EXEMPTED", "available": "AVAILABLE", "no-fix": "NO FIX", "unverified": "UNVERIFIED"}


def _ts(when):
    return durations.format_ts(when) if when else "?"


def exemptions(report: Report) -> Dict[str, str]:
    return {p.package: p.exemption_value for p in report.packages if p.status == "blocked" and p.exemption_value}


def comment_for(p: PackageResult) -> str:
    ids = ", ".join(dict.fromkeys(f.advisory for f in p.findings if f.fix_version))
    return "%s: allows %s %s (uploaded %s) and nothing uploaded after it" % (ids, p.display, p.target_version, _ts(p.target_uploaded))


def snippet(report: Report, layout: str = "pyproject") -> str:
    blocked = report.blocked
    if not blocked:
        return ""
    header = "[tool.uv.exclude-newer-package]" if layout == "pyproject" else "[exclude-newer-package]"
    lines = [header]
    for p in blocked:
        lines.append('%s = "%s"  # %s' % (_key(p.package), p.exemption_value, comment_for(p)))
    return "\n".join(lines)


def _key(name: str) -> str:
    return name if all(c.isalnum() or c in "-_" for c in name) else '"%s"' % name


def commands(report: Report) -> List[str]:
    blocked = report.blocked
    if not blocked:
        return []
    if report.input_kind == "uv.lock":
        return ["uv lock " + " ".join("--upgrade-package %s==%s" % (p.package, p.target_version) for p in blocked)]
    flags = " ".join("--exclude-newer-package %s=%s" % (p.package, p.exemption_value) for p in blocked)
    pins = " ".join("--upgrade-package %s==%s" % (p.package, p.target_version) for p in blocked)
    return ["uv pip compile <your .in file> -o %s %s %s" % (os.path.basename(report.input_file), flags, pins)]


def summary_counts(report: Report) -> Dict[str, int]:
    out = {k: 0 for k in LABEL}
    for p in report.packages:
        out[p.status] += 1
    return out


def _headline(report: Report) -> str:
    c = summary_counts(report)
    if not report.cooldown_configured:
        return "no cooldown configured: nothing to exempt"
    if not report.packages:
        return "no known vulnerabilities in %d checked packages" % report.checked
    bits = ["%d blocked by the cooldown" % c["blocked"]]
    if c["exempted"]:
        bits.append("%d already exempted (run uv lock to pick up the fix)" % c["exempted"])
    if c["available"]:
        bits.append("%d fixable without an exemption" % c["available"])
    if c["no-fix"]:
        bits.append("%d with no fix released" % c["no-fix"])
    if c["unverified"]:
        bits.append("%d could not be verified" % c["unverified"])
    return ", ".join(bits)


def text(report: Report, layout: str = "pyproject") -> str:
    out = ["cooldown-exempt %s" % __version__,
           "input:    %s (%d packages checked%s)" % (report.input_file, report.checked,
                                                    (", %d skipped" % len(report.skipped)) if report.skipped else ""),
           "cooldown: %s" % report.cooldown_description,
           "result:   %s" % _headline(report), ""]
    for p in report.packages:
        arrow = " -> %s" % p.target_version if p.target_version else ""
        when = "  (fix uploaded %s)" % _ts(p.target_uploaded) if p.target_uploaded else ""
        out.append("%-10s %s %s%s%s" % (LABEL[p.status], p.display, p.locked, arrow, when))
        for f in p.findings:
            al = (" " + " ".join(f.aliases[:2])) if f.aliases else ""
            tail = ""
            if f.fix_version and p.target_version and f.fix_version != p.target_version:
                tail = " [fixed in %s]" % f.fix_version
            elif not f.fix_version:
                tail = " [%s]" % (f.note or "no fix")
            out.append("           %s%s%s: %s" % (f.advisory, al, tail, f.summary))
        if p.existing is not None:
            out.append("           existing exemption: %s" % p.existing)
        for wmsg in p.warnings:
            out.append("           ! %s" % wmsg)
    if report.packages:
        out.append("")
    snip = snippet(report, layout)
    if snip:
        out += ["Proposed exemptions (review, then add to %s):" % ("uv.toml" if layout == "uv.toml" else "pyproject.toml"), snip, ""]
        for c in commands(report):
            out.append("then: " + c)
        out.append("")
        out.append("Each timestamp lets exactly that release through and nothing uploaded after it. Remove the entry once your global cooldown has passed that date.")
        out.append("")
    for s in report.stale:
        out.append("stale exemption: %s = %s  (%s)" % (s.key, s.raw, s.reason))
    for k in report.unbounded:
        out.append("note: %s = false switches the cooldown off for that package forever; prefer a timestamp" % k)
    for n in report.notes:
        out.append("note: %s" % n)
    for e in report.errors:
        out.append("error: %s" % e)
    if report.skipped:
        by = {}
        for s in report.skipped:
            by.setdefault(s.reason, []).append(s.name)
        for reason, names in by.items():
            out.append("skipped %d (%s): %s" % (len(names), reason, ", ".join(names[:6]) + (", ..." if len(names) > 6 else "")))
    return "\n".join(out).rstrip() + "\n"


def as_dict(report: Report, layout: str = "pyproject") -> dict:
    pk = []
    for p in report.packages:
        pk.append({
            "package": p.package, "locked": p.locked, "status": p.status,
            "target_version": p.target_version, "target_uploaded": _ts(p.target_uploaded) if p.target_uploaded else None,
            "effective_cutoff": _ts(p.effective_cutoff) if p.effective_cutoff else None,
            "exemption": p.exemption_value, "action": p.action, "existing_exemption": p.existing,
            "fix_age_hours": None if p.fresh_hours is None else round(p.fresh_hours, 1),
            "also_affecting_target": p.residual, "warnings": p.warnings,
            "findings": [{"advisory": f.advisory, "aliases": f.aliases, "summary": f.summary, "status": f.status,
                          "fixed_in_advisory": f.fix_event, "fix_version": f.fix_version,
                          "fix_uploaded": _ts(f.fix_uploaded) if f.fix_uploaded else None, "note": f.note}
                         for f in p.findings],
        })
    return {
        "tool": "cooldown-exempt", "version": __version__, "generated": _ts(report.now),
        "input": {"kind": report.input_kind, "file": report.input_file, "checked": report.checked},
        "cooldown": {"configured": report.cooldown_configured, "description": report.cooldown_description},
        "summary": summary_counts(report),
        "packages": pk,
        "exemptions": exemptions(report),
        "snippet": snippet(report, layout),
        "commands": commands(report),
        "stale_exemptions": [{"package": s.key, "value": s.raw, "reason": s.reason} for s in report.stale],
        "unbounded_exemptions": report.unbounded,
        "skipped": [{"package": s.name, "reason": s.reason} for s in report.skipped],
        "errors": report.errors, "notes": report.notes,
    }


def json_text(report: Report, layout: str = "pyproject") -> str:
    return json.dumps(as_dict(report, layout), indent=2) + "\n"


def markdown(report: Report, layout: str = "pyproject") -> str:
    out = ["## cooldown-exempt", "", "**%s**" % _headline(report), "",
           "Input `%s` - cooldown %s" % (report.input_file, report.cooldown_description), ""]
    if report.packages:
        out += ["| Status | Package | Locked | Fix | Fix uploaded | Advisories |", "|---|---|---|---|---|---|"]
        for p in report.packages:
            adv = ", ".join(dict.fromkeys(f.advisory for f in p.findings))
            out.append("| %s | `%s` | %s | %s | %s | %s |" % (LABEL[p.status], p.display, p.locked, p.target_version or "-",
                                                         _ts(p.target_uploaded) if p.target_uploaded else "-", adv))
        out.append("")
    snip = snippet(report, layout)
    if snip:
        out += ["### Proposed exemptions", "", "Review, then add to `%s`:" % ("uv.toml" if layout == "uv.toml" else "pyproject.toml"),
                "", "```toml", snip, "```", ""]
        for c in commands(report):
            out += ["```bash", c, "```", ""]
    for p in report.packages:
        for wmsg in p.warnings:
            out.append("- :warning: **%s**: %s" % (p.display, wmsg))
    for s in report.stale:
        out.append("- stale exemption `%s = %s`: %s" % (s.key, s.raw, s.reason))
    for e in report.errors:
        out.append("- :x: %s" % e)
    for n in report.notes:
        out.append("- %s" % n)
    return "\n".join(out).rstrip() + "\n"


def _esc(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotations(report: Report) -> str:
    out = []
    for p in report.packages:
        if p.status == "no-fix":
            continue
        level = "error" if p.status == "blocked" else "warning"
        if p.status == "blocked":
            msg = "%s %s has a security fix (%s) hidden by your cooldown. Proposed: exclude-newer-package %s = \"%s\"" % (
                p.display, p.locked, p.target_version, p.package, p.exemption_value)
        elif p.status == "unverified":
            msg = "%s %s could not be checked: %s" % (p.display, p.locked, "; ".join(p.warnings))
        else:
            msg = "%s %s is vulnerable; fixed in %s which your cooldown already allows (run uv lock --upgrade-package)" % (
                p.display, p.locked, p.target_version)
        out.append("::%s file=%s,line=%d,title=cooldown-exempt::%s" % (level, _esc(p.source_file or report.input_file), p.line, _esc(msg)))
    return "\n".join(out) + ("\n" if out else "")


def sarif(report: Report) -> str:
    rules, results, seen = [], [], set()
    for p in report.packages:
        if p.status == "unverified":
            continue
        for f in p.findings:
            if f.advisory not in seen:
                seen.add(f.advisory)
                rules.append({"id": f.advisory, "name": f.advisory, "shortDescription": {"text": f.summary or f.advisory},
                              "helpUri": "https://osv.dev/vulnerability/%s" % f.advisory})
            level = {"blocked": "error", "exempted": "warning", "available": "warning"}.get(p.status, "note")
            if f.fix_version:
                msg = "%s %s is affected by %s; fixed in %s (uploaded %s)." % (p.display, p.locked, f.advisory, f.fix_version, _ts(f.fix_uploaded))
                if p.status == "blocked":
                    msg += " The cooldown hides it. Proposed: exclude-newer-package %s = \"%s\"." % (p.package, p.exemption_value)
            else:
                msg = "%s %s is affected by %s; no fixed release (%s)." % (p.display, p.locked, f.advisory, f.note or "none known")
            try:
                uri = os.path.relpath(p.source_file or report.input_file)
            except ValueError:
                uri = p.source_file or report.input_file
            results.append({"ruleId": f.advisory, "level": level, "message": {"text": msg},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri.replace(os.sep, "/")},
                                                                "region": {"startLine": max(1, p.line)}}}]})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "cooldown-exempt", "version": __version__,
                                         "informationUri": "https://github.com/ysskrishna/cooldown-exempt", "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2) + "\n"
