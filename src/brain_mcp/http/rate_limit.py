"""Fixed-window in-memory rate limiting (single instance, no dependency).

Clocks return seconds (``time.time``-compatible) so tests can inject one.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

Clock = Callable[[], float]

# Bound memory under a spray of distinct keys: once full, expired windows are
# swept; if still full, the limiter fails closed for new keys.
_MAX_KEYS = 10_000


class FixedWindowLimiter:
    def __init__(self, limit: int, window_s: float, clock: Clock = time.time) -> None:
        self._limit = limit
        self._window_s = window_s
        self._clock = clock
        self._windows: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def _current(self, key: str, now: float) -> tuple[int, float] | None:
        entry = self._windows.get(key)
        if entry is None or entry[1] <= now:
            if len(self._windows) >= _MAX_KEYS:
                self._windows = {k: v for k, v in self._windows.items() if v[1] > now}
                if len(self._windows) >= _MAX_KEYS:
                    return None
            entry = (0, now + self._window_s)
            self._windows[key] = entry
        return entry

    def hit(self, key: str) -> bool:
        """Record a hit; True means the caller is now over the limit."""
        with self._lock:
            entry = self._current(key, self._clock())
            if entry is None:
                return True
            count = entry[0] + 1
            self._windows[key] = (count, entry[1])
            return count > self._limit


class LoginRateLimiter:
    """Admin-login throttle: short exponential backoff per key, plus a global slow mode.

    A wrong password blocks that key for 2 s, then 4, 8, 16, 32 and at most 60 s (the count
    resets after 15 minutes without a failure). The check runs before any scrypt work. Behind the
    deployed proxy chain all anonymous clients may share ONE key, so the block is
    deliberately short: the owner is delayed by at most a minute, never locked out for long.
    Globally, more than ``GLOBAL_FAILURES_PER_HOUR`` failures in an hour switch to slow mode
    (one attempt per 10 s for everybody), which caps the scrypt CPU an attacker can burn.
    Residual risk: an attacker who retries exactly when the block expires can keep the owner's
    attempts colliding with theirs; the owner retries a few seconds later. Per-source limits live
    in the front proxy (a rate limit by real client address).
    """

    BASE_DELAY_S = 2.0
    MAX_DELAY_S = 60.0
    RESET_AFTER_S = 15 * 60
    GLOBAL_FAILURES_PER_HOUR = 60
    SLOW_MODE_GAP_S = 10.0

    def __init__(self, clock: Clock = time.time) -> None:
        self._clock = clock
        self._keys: dict[
            str, tuple[int, float, float]
        ] = {}  # failures, last_failure, blocked_until
        self._global: list[float] = []
        self._next_slow_ok = 0.0
        self._lock = threading.Lock()

    def _slow_mode(self, now: float) -> bool:
        self._global = [t for t in self._global if t > now - 3600]
        return len(self._global) >= self.GLOBAL_FAILURES_PER_HOUR

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            now = self._clock()
            entry = self._keys.get(ip)
            if entry is not None and now < entry[2]:
                return True
            return self._slow_mode(now) and now < self._next_slow_ok

    def record_failure(self, ip: str) -> None:
        with self._lock:
            now = self._clock()
            if len(self._keys) >= _MAX_KEYS:
                self._keys = {k: v for k, v in self._keys.items() if v[2] > now}
            failures, last, _ = self._keys.get(ip, (0, 0.0, 0.0))
            if now - last > self.RESET_AFTER_S:
                failures = 0
            failures += 1
            delay = min(self.BASE_DELAY_S * 2 ** (failures - 1), self.MAX_DELAY_S)
            self._keys[ip] = (failures, now, now + delay)
            self._global.append(now)
            if self._slow_mode(now):
                self._next_slow_ok = now + self.SLOW_MODE_GAP_S
