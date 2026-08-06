"""Integration: RateLimiter is wired into the crawl + http path."""
import pytest

from src.crawler import Crawler
from src.http_client import grab
from src.rate_limit import RateLimiter


# ---- Crawler constructor ---------------------------------------------------


def test_crawler_accepts_and_stores_limiter():
    rl = RateLimiter(rate=2.0)
    c = Crawler(limiter=rl)
    assert c._limiter is rl


def test_crawler_limiter_defaults_to_none():
    c = Crawler()
    assert c._limiter is None


# ---- grab() limiter invocation --------------------------------------------


def test_grab_invokes_limiter_before_request(monkeypatch):
    """When a limiter is passed, grab() must call acquire(host) first."""
    import src.http_client as http_client

    class FakeResponse:
        def __init__(self, url):
            self.url = url
            self.status_code = 200
            self._content = b""
            self.headers = {"Content-Type": "text/html"}
            self.encoding = "utf-8"

        def raise_for_status(self):
            pass

    class FakeSession:
        def get(self, url, **kwargs):
            return FakeResponse(url)

    monkeypatch.setattr(http_client, "build_session", lambda s: FakeSession())
    monkeypatch.setattr(http_client.Response, "from_requests",
                        classmethod(lambda cls, r: r))

    rl = RateLimiter(rate=10.0, capacity=10.0, jitter=0.0)
    captured = {"acquired": []}

    real_acquire = rl.acquire

    def spy_acquire(host):
        captured["acquired"].append(host)
        real_acquire(host)

    monkeypatch.setattr(rl, "acquire", spy_acquire)

    grab("http://target.test/p", limiter=rl)
    assert captured["acquired"] == ["target.test"]


def test_grab_without_limiter_does_not_raise(monkeypatch):
    """No limiter = legacy behavior, must keep working."""
    import src.http_client as http_client

    class FakeResponse:
        status_code = 200
        _content = b"x"
        url = "http://t/"
        headers = {"Content-Type": "text/html"}
        encoding = "utf-8"
        def raise_for_status(self):
            pass

    class FakeSession:
        def get(self, url, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(http_client, "build_session", lambda s: FakeSession())
    monkeypatch.setattr(http_client.Response, "from_requests",
                        classmethod(lambda cls, r: r))

    r = grab("http://t/", limiter=None)
    assert r.status_code == 200
