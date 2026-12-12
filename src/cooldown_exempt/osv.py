"""OSV.dev: which locked versions are vulnerable, and what are the advisories."""
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

from .client import Client
from .errors import NetworkError
from .models import Dependency

OSV_URL = "https://api.osv.dev"
BATCH = 1000
MAX_PAGES = 20


class Osv:
    def __init__(self, client: Client, base_url: str = OSV_URL, workers: int = 8):
        self.client = client
        self.base = base_url.rstrip("/")
        self.workers = workers
        self._vulns: Dict[str, dict] = {}

    def query_batch(self, deps: List[Dependency]) -> List[List[str]]:
        """Vulnerability ids per dependency, in order. Follows OSV pagination."""
        out: List[List[str]] = [[] for _ in deps]
        for start in range(0, len(deps), BATCH):
            chunk = deps[start:start + BATCH]
            pending = [(i, None) for i in range(len(chunk))]
            pages = 0
            while pending:
                pages += 1
                if pages > MAX_PAGES:
                    raise NetworkError("OSV pagination did not finish after %d pages" % MAX_PAGES)
                queries = []
                for i, token in pending:
                    q = {"package": {"name": chunk[i].name, "ecosystem": "PyPI"}, "version": chunk[i].version}
                    if token:
                        q["page_token"] = token
                    queries.append(q)
                res = self.client.post_json(self.base + "/v1/querybatch", {"queries": queries})
                results = res.get("results") if isinstance(res, dict) else None
                if not isinstance(results, list) or len(results) != len(queries):
                    raise NetworkError("OSV querybatch returned an unexpected response")
                nxt = []
                for (i, _), r in zip(pending, results):
                    for v in (r or {}).get("vulns", []) or []:
                        vid = v.get("id")
                        if vid and vid not in out[start + i]:
                            out[start + i].append(vid)
                    token = (r or {}).get("next_page_token")
                    if token:
                        nxt.append((i, token))
                pending = nxt
        return out

    def get_vuln(self, vuln_id: str) -> dict:
        if vuln_id not in self._vulns:
            data = self.client.get_json("%s/v1/vulns/%s" % (self.base, vuln_id))
            if not isinstance(data, dict):
                raise NetworkError("OSV returned an unexpected record for %s" % vuln_id)
            self._vulns[vuln_id] = data
        return self._vulns[vuln_id]

    def get_vulns(self, ids: List[str]) -> Dict[str, dict]:
        """Fetch many advisories concurrently. Failed ids are simply missing from the result."""
        todo = [i for i in dict.fromkeys(ids) if i not in self._vulns]

        def one(i):
            try:
                self.get_vuln(i)
                return None
            except NetworkError as exc:
                return "%s: %s" % (i, exc)

        self.failed: List[str] = []
        if todo:
            with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(todo)))) as pool:
                self.failed = [e for e in pool.map(one, todo) if e]
        return {i: self._vulns[i] for i in ids if i in self._vulns}
