"""PyPI JSON API: every release of a package with upload times and yanked flags (one call per package)."""
import datetime as dt
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional

from packaging.version import InvalidVersion, Version

from . import durations
from .client import Client
from .errors import NetworkError

PYPI_URL = "https://pypi.org"


@dataclass
class Release:
    raw: str
    version: Version
    first_upload: dt.datetime
    last_upload: dt.datetime   # the exemption must cover this: uv filters per file
    yanked: bool               # every file yanked


class PackageNotFound(NetworkError):
    pass


class PyPI:
    def __init__(self, client: Client, base_url: str = PYPI_URL, workers: int = 8):
        self.client = client
        self.base = base_url.rstrip("/")
        self.workers = workers
        self._cache: Dict[str, Dict[str, Release]] = {}

    def releases(self, name: str) -> Dict[str, Release]:
        if name in self._cache:
            return self._cache[name]
        try:
            data = self.client.get_json("%s/pypi/%s/json" % (self.base, name))
        except NetworkError as exc:
            if exc.status == 404:
                raise PackageNotFound("%s is not on PyPI (404)" % name, status=404) from None
            raise
        rel = data.get("releases") if isinstance(data, dict) else None
        if not isinstance(rel, dict):
            raise NetworkError("PyPI returned an unexpected record for %s" % name)
        out: Dict[str, Release] = {}
        for raw, files in rel.items():
            try:
                version = Version(raw)
            except InvalidVersion:
                continue
            times = []
            yanks = []
            for f in files or []:
                stamp = f.get("upload_time_iso_8601") or f.get("upload_time")
                if not stamp:
                    continue
                parsed = durations.parse_timestamp(stamp)
                if parsed is None:
                    continue
                times.append(parsed)
                yanks.append(bool(f.get("yanked")))
            if not times:
                continue
            out[raw] = Release(raw, version, min(times), max(times), all(yanks))
        self._cache[name] = out
        return out

    def prefetch(self, names: List[str]) -> Dict[str, Optional[str]]:
        """Fetch many packages concurrently; returns {name: error message or None}."""
        def one(n):
            try:
                self.releases(n)
                return n, None
            except NetworkError as exc:
                return n, str(exc)

        if not names:
            return {}
        with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(names)))) as pool:
            return dict(pool.map(one, names))
