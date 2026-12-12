import datetime as dt
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Dependency:
    name: str            # as written in the file
    version: str
    source_file: str = ""
    line: int = 1


@dataclass
class Skipped:
    name: str
    reason: str


@dataclass
class Finding:
    """One advisory affecting one locked package."""
    package: str
    locked: str
    advisory: str
    aliases: List[str]
    summary: str
    fix_event: Optional[str]               # version named by the advisory
    fix_version: Optional[str]             # first real, non-yanked, acceptable release >= fix_event
    fix_uploaded: Optional[dt.datetime]    # when the last file of fix_version appeared on PyPI
    status: str                            # blocked | exempted | available | no-fix | unverified
    note: str = ""


@dataclass
class PackageResult:
    package: str                           # normalised name
    display: str
    locked: str
    findings: List[Finding] = field(default_factory=list)
    status: str = "available"              # blocked | exempted | available | no-fix | unverified
    target_version: Optional[str] = None
    target_uploaded: Optional[dt.datetime] = None
    exemption_value: Optional[str] = None  # timestamp to write
    action: Optional[str] = None           # add | update (only when blocked)
    existing: Optional[str] = None         # existing exemption, for display
    effective_cutoff: Optional[dt.datetime] = None
    fresh_hours: Optional[float] = None    # age of the fix at run time
    line: int = 1
    source_file: str = ""
    residual: List[str] = field(default_factory=list)   # advisories that also affect the target
    warnings: List[str] = field(default_factory=list)


@dataclass
class StaleEntry:
    key: str
    raw: str
    reason: str


@dataclass
class Report:
    now: dt.datetime
    input_kind: str                        # uv.lock | requirements
    input_file: str
    cooldown_description: str
    cooldown_configured: bool
    checked: int = 0
    skipped: List = field(default_factory=list)
    packages: List[PackageResult] = field(default_factory=list)   # only packages with advisories
    stale: List[StaleEntry] = field(default_factory=list)
    unbounded: List[str] = field(default_factory=list)            # entries set to false
    errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def by_status(self, status):
        return [p for p in self.packages if p.status == status]

    @property
    def blocked(self):
        return self.by_status("blocked")
