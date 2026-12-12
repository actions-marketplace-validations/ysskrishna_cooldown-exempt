"""Tiny JSON-over-HTTP client with retries. Everything network-related goes through this
interface, so tests (and users with mirrors or proxies) can swap it out."""
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from . import __version__
from .errors import NetworkError

RETRY_STATUS = {429, 500, 502, 503, 504}


class Client:
    """Interface: get_json(url) and post_json(url, body); both return parsed JSON or raise NetworkError."""

    def get_json(self, url: str) -> Any:  # pragma: no cover - interface
        raise NotImplementedError

    def post_json(self, url: str, body: Any) -> Any:  # pragma: no cover - interface
        raise NotImplementedError


class UrllibClient(Client):
    def __init__(self, timeout: float = 20.0, retries: int = 2, backoff: float = 0.8,
                 sleep: Callable[[float], None] = time.sleep, opener: Optional[Callable] = None):
        self.timeout = timeout
        self.retries = max(0, retries)
        self.backoff = backoff
        self._sleep = sleep
        self._open = opener or urllib.request.urlopen

    def _request(self, url: str, body: Any = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"User-Agent": "cooldown-exempt/%s (+https://github.com/ysskrishna/cooldown-exempt)" % __version__,
                   "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        last: Optional[NetworkError] = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers)
            try:
                with self._open(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                try:
                    return json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    raise NetworkError("%s returned something that is not JSON" % url) from None
            except urllib.error.HTTPError as exc:
                last = NetworkError("%s -> HTTP %s" % (url, exc.code), status=exc.code)
                if exc.code not in RETRY_STATUS:
                    raise last from None
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                last = NetworkError("%s -> %s" % (url, reason))
            if attempt < self.retries:
                self._sleep(self.backoff * (2 ** attempt))
        assert last is not None
        raise last

    def get_json(self, url: str) -> Any:
        return self._request(url)

    def post_json(self, url: str, body: Any) -> Any:
        return self._request(url, body)
