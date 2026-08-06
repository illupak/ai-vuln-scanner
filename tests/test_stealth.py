"""Tests for S6.T4 stealth: UA rotation + optional proxy."""
from src.config import Settings
from src.http_client import (
    DEFAULT_USER_AGENT,
    UA_POOL,
    build_session,
    grab,
    pick_user_agent,
)


def test_pick_user_agent_rotates_when_stealth_on():
    settings = Settings(stealth_user_agents=True)
    uas = {pick_user_agent(settings) for _ in range(len(UA_POOL) * 2)}
    assert len(uas) > 1, "UA pool must rotate, got a single UA"
    assert all(ua in UA_POOL for ua in uas)


def test_pick_user_agent_fixed_when_stealth_off():
    settings = Settings(stealth_user_agents=False)
    assert pick_user_agent(settings) == DEFAULT_USER_AGENT


def test_build_session_sets_proxy(monkeypatch):
    settings = Settings(http_proxy="http://127.0.0.1:8080")
    session = build_session(settings)
    assert session.proxies == {
        "http": "http://127.0.0.1:8080",
        "https": "http://127.0.0.1:8080",
    }


def test_build_session_no_proxy_by_default():
    session = build_session(Settings())
    assert session.proxies in ({}, {"http": None, "https": None})


def test_grab_sends_rotated_ua(monkeypatch):
    """grab() must stamp a browser-like UA on the outgoing request."""
    captured = {}

    class FakeSession:
        def get(self, url, **kwargs):
            captured["headers"] = kwargs.get("headers", {})
            return _fake_response()

    monkeypatch.setattr("src.http_client.build_session", lambda s: FakeSession())
    grab("http://target.test/x", settings=Settings(stealth_user_agents=True))
    ua = captured["headers"]["User-Agent"]
    assert ua in UA_POOL, f"expected pooled UA, got {ua!r}"


def test_grab_respects_caller_pinned_ua(monkeypatch):
    captured = {}

    class FakeSession:
        def get(self, url, **kwargs):
            captured["headers"] = kwargs.get("headers", {})
            return _fake_response()

    monkeypatch.setattr("src.http_client.build_session", lambda s: FakeSession())
    grab(
        "http://target.test/x",
        settings=Settings(stealth_user_agents=True),
        headers={"User-Agent": "custom-agent/1.0"},
    )
    assert captured["headers"]["User-Agent"] == "custom-agent/1.0"


def _fake_response():
    import requests

    r = requests.Response()
    r.status_code = 200
    r._content = b"ok"
    r.url = "http://target.test/x"
    r.encoding = "utf-8"
    return r
