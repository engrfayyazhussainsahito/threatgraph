"""In-memory sliding-window limiter for failed login attempts.

Limitation (documented in ASSUMPTIONS.md): state is per process. Run a shared limiter
(or a reverse-proxy limit) if the backend is scaled to several workers.
"""

from __future__ import annotations

import threading
import time
from collections import deque

_MAX_KEYS = 10_000


class FailureLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        dq = self._hits.get(key)
        if dq is None:
            return deque()
        while dq and now - dq[0] > self.window:
            dq.popleft()
        if not dq:
            self._hits.pop(key, None)
        return dq

    def is_blocked(self, *keys: str) -> bool:
        now = time.monotonic()
        with self._lock:
            return any(len(self._prune(k, now)) >= self.limit for k in keys)

    def record_failure(self, *keys: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > _MAX_KEYS:
                for k in list(self._hits):
                    self._prune(k, now)
            for k in keys:
                self._hits.setdefault(k, deque()).append(now)

    def reset(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._hits.pop(k, None)


class HitLimiter:
    """Sliding-window limiter that counts every call (used for expensive endpoints such as uploads
    and URL fetches). In-memory and per process, like FailureLimiter."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > _MAX_KEYS:
                for k in [k for k, dq in self._hits.items() if not dq or now - dq[-1] > self.window]:
                    self._hits.pop(k, None)
            dq = self._hits.setdefault(key, deque())
            while dq and now - dq[0] > self.window:
                dq.popleft()
            if len(dq) >= self.limit:
                return False
            dq.append(now)
            return True
