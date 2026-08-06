"""Tests for src.rate_limit (token-bucket RateLimiter)."""
import time

from src.rate_limit import RateLimiter, host_of


class FakeClock:
    """Monotonic clock substitute for deterministic tests."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, dt: float) -> None:
        self.now += dt


# ---------------------------------------------------------------------------
# host_of
# ---------------------------------------------------------------------------


def test_host_of_extracts_netloc():
    assert host_of("http://example.com/path") == "example.com"
    assert host_of("http://example.com:8080/path") == "example.com:8080"
    assert host_of("https://sub.example.com/") == "sub.example.com"


def test_host_of_handles_garbage():
    assert host_of("not-a-url") in ("",)  # urlparse returns empty netloc
    assert host_of("") == ""


# ---------------------------------------------------------------------------
# rate / capacity / disable
# ---------------------------------------------------------------------------


def test_zero_rate_disables_limiter():
    clk = FakeClock()
    rl = RateLimiter(rate=0.0, clock=clk)
    for _ in range(1000):
        rl.acquire("a.test")
    assert rl.wait_time("a.test") == 0.0


def test_capacity_defaults_to_rate_when_rate_above_one():
    rl = RateLimiter(rate=5.0)
    assert rl.capacity == 5.0


def test_capacity_defaults_to_one_when_rate_below_one():
    rl = RateLimiter(rate=0.5)
    assert rl.capacity == 1.0


def test_explicit_capacity_is_honored():
    rl = RateLimiter(rate=2.0, capacity=10.0)
    assert rl.capacity == 10.0


def test_rate_and_capacity_exposed_as_properties():
    rl = RateLimiter(rate=3.0, capacity=7.0)
    assert rl.rate == 3.0
    assert rl.capacity == 7.0


# ---------------------------------------------------------------------------
# wait_time semantics
# ---------------------------------------------------------------------------


def test_wait_time_zero_when_full_bucket():
    clk = FakeClock()
    rl = RateLimiter(rate=2.0, capacity=5.0, clock=clk)
    # New bucket starts full at capacity=5.
    assert rl.wait_time("a.test") == 0.0


def test_wait_time_grows_when_bucket_empty():
    clk = FakeClock()
    rl = RateLimiter(rate=2.0, capacity=1.0, clock=clk)
    # Drain the bucket.
    rl.acquire("a.test")
    wait = rl.wait_time("a.test")
    # Need 1 token at 2/s = 0.5s.
    assert 0.4 <= wait <= 0.6


def test_wait_time_decreases_after_clock_advance():
    clk = FakeClock()
    rl = RateLimiter(rate=2.0, capacity=1.0, clock=clk)
    rl.acquire("a.test")
    wait1 = rl.wait_time("a.test")
    clk.advance(0.5)
    wait2 = rl.wait_time("a.test")
    assert wait2 < wait1


# ---------------------------------------------------------------------------
# acquire (real timing)
# ---------------------------------------------------------------------------


def test_acquire_blocks_until_bucket_refills():
    rl = RateLimiter(rate=20.0, capacity=1.0, jitter=0.0)
    # Drain
    rl.acquire("a.test")
    t0 = time.monotonic()
    rl.acquire("a.test")
    elapsed = time.monotonic() - t0
    # 1 token at 20/s = 0.05s
    assert 0.03 <= elapsed <= 0.20


def test_acquire_burst_within_capacity_is_fast():
    rl = RateLimiter(rate=100.0, capacity=10.0, jitter=0.0)
    t0 = time.monotonic()
    for _ in range(10):
        rl.acquire("a.test")
    elapsed = time.monotonic() - t0
    # 10 tokens available immediately.
    assert elapsed < 0.05


def test_per_host_buckets_are_independent():
    rl = RateLimiter(rate=20.0, capacity=1.0, jitter=0.0)
    # Drain a.test.
    rl.acquire("a.test")
    # b.test is a fresh bucket — should be instant.
    t0 = time.monotonic()
    rl.acquire("b.test")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.05


# ---------------------------------------------------------------------------
# context manager / reset / hosts
# ---------------------------------------------------------------------------


def test_gate_context_manager_acquires_token():
    rl = RateLimiter(rate=10.0, capacity=1.0, jitter=0.0)
    with rl.gate("a.test"):
        pass  # token consumed
    wait = rl.wait_time("a.test")
    assert wait > 0.0


def test_reset_clears_all_buckets():
    clk = FakeClock()
    rl = RateLimiter(rate=2.0, capacity=1.0, clock=clk)
    rl.acquire("a.test")
    rl.acquire("b.test")
    rl.reset()
    assert rl.wait_time("a.test") == 0.0
    assert rl.wait_time("b.test") == 0.0


def test_hosts_lists_known_buckets():
    rl = RateLimiter(rate=2.0, capacity=1.0)
    rl.acquire("a.test")
    rl.acquire("b.test")
    hosts = set(rl.hosts())
    assert hosts == {"a.test", "b.test"}


def test_repr_is_informative():
    rl = RateLimiter(rate=3.0, capacity=7.0)
    r = repr(rl)
    assert "3.0" in r and "7.0" in r
