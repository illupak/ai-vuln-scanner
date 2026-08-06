"""Per-host token-bucket rate limiter.

Used by the HTTP client to throttle requests to a target so the scanner
stays polite and doesn't trip WAFs/rate-limits on the target side.

Design choices:
  * Per-host buckets (not global) so that probing multiple parallel targets
    doesn't starve each other.
  * Token-bucket (not fixed delay) so bursts of up to `capacity` are OK,
    while sustained rate is capped at `rate` tokens/sec.
  * Pure stdlib, no locks-held-across-yield issues; thread-safe via
    threading.Lock (sync callers) AND a monotonic clock provider that
    tests can patch to a fake clock.
  * Adds small jitter to the wait time so a swarm of scanners doesn't
    synchronize their sleeps (jitter is capped at 25% of the computed wait).
"""
from __future__ import annotations

import random
import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from typing import Callable, Iterator


class RateLimiter:
    """Per-host token-bucket limiter.

    Parameters
    ----------
    rate : float
        Tokens per second (sustained request budget).
    capacity : float
        Maximum burst (bucket size). Defaults to `rate` so bursts don't
        exceed the steady-state rate.
    jitter : float
        Maximum random jitter as a fraction of the computed wait (0.0-1.0).
        Default 0.25 (25%) avoids synchronized sleeps across scans.
    clock : callable
        Monotonic clock in seconds. Injectable for tests.
    """

    def __init__(
        self,
        rate: float = 2.0,
        capacity: float | None = None,
        jitter: float = 0.25,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._rate = max(0.0, float(rate))
        self._capacity = capacity if capacity is not None else max(1.0, self._rate)
        self._jitter = max(0.0, min(1.0, float(jitter)))
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = defaultdict(
            lambda: (self._capacity, self._clock())
        )
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ API
    @property
    def rate(self) -> float:
        return self._rate

    @property
    def capacity(self) -> float:
        return self._capacity

    def wait_time(self, host: str) -> float:
        """Seconds to wait for the next token, without acquiring it."""
        with self._lock:
            tokens, last = self._buckets[host]
            now = self._clock()
            tokens = min(self._capacity, tokens + (now - last) * self._rate)
            deficit = 1.0 - tokens
            if deficit <= 0:
                return 0.0
            return deficit / self._rate if self._rate > 0 else float("inf")

    def acquire(self, host: str) -> None:
        """Block until a token is available for `host`, then consume it."""
        if self._rate <= 0:
            return  # disabled
        while True:
            with self._lock:
                tokens, last = self._buckets[host]
                now = self._clock()
                tokens = min(self._capacity, tokens + (now - last) * self._rate)
                if tokens >= 1.0:
                    self._buckets[host] = (tokens - 1.0, now)
                    return
                # Need more — compute wait under the lock to keep it accurate,
                # but release before sleeping so other hosts can proceed.
                deficit = 1.0 - tokens
                wait = deficit / self._rate
            if self._jitter > 0:
                wait += random.uniform(0, self._jitter * wait)
            time.sleep(wait)

    def reset(self) -> None:
        """Reset all buckets (mainly for tests)."""
        with self._lock:
            self._buckets.clear()

    @contextmanager
    def gate(self, host: str) -> Iterator[None]:
        """Context manager that acquires a token for `host` on enter."""
        self.acquire(host)
        yield

    # -------------------------------------------------------------- helpers
    def hosts(self) -> list[str]:
        with self._lock:
            return list(self._buckets.keys())

    def __repr__(self) -> str:
        return f"RateLimiter(rate={self._rate}, capacity={self._capacity})"


def host_of(url: str) -> str:
    """Extract the host (with port) from a URL for bucket keying."""
    from urllib.parse import urlparse

    p = urlparse(url)
    return p.netloc or p.hostname or ""
