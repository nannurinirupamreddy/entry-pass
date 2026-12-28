"""State the gate needs: used pass ids (replay protection), revoked holders,
and a per-device token bucket. In-memory and guarded by one lock, so a single
process gives exactly-once use; a Redis version would use SET NX with a TTL.
"""
from __future__ import annotations

import threading


class GateStore:
    def __init__(self, rate_per_sec: float = 5.0, burst: int = 10):
        self._lock = threading.Lock()
        self._used: dict[str, int] = {}          # pass_id -> expires_at
        self._revoked: set[str] = set()
        self._buckets: dict[str, tuple[float, float]] = {}  # device -> (tokens, last_ts)
        self.rate, self.burst = rate_per_sec, burst

    def claim(self, pass_id: str, expires_at: int, now: int) -> bool:
        """Mark a pass used. Returns False if it was already used."""
        with self._lock:
            if pass_id in self._used:
                return False
            self._used[pass_id] = expires_at
            if len(self._used) > 10_000:          # drop entries that can no longer replay
                self._used = {k: v for k, v in self._used.items() if v >= now - 5}
            return True

    def revoke(self, holder_id: str) -> None:
        with self._lock:
            self._revoked.add(holder_id)

    def is_revoked(self, holder_id: str) -> bool:
        with self._lock:
            return holder_id in self._revoked

    def allow(self, device_id: str, now: float) -> bool:
        """Token bucket per device: `burst` requests at once, refilled at `rate`/s."""
        with self._lock:
            tokens, last = self._buckets.get(device_id, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < 1:
                self._buckets[device_id] = (tokens, now)
                return False
            self._buckets[device_id] = (tokens - 1, now)
            return True
