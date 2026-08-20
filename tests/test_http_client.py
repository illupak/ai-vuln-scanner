"""Tests for src.http_client using a local in-process HTTP server."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.http_client import (
    Response,
    absolute_url,
    auth_request_headers,
    build_session,
    grab,
    get_with_delay,
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/slow":
            import time

            time.sleep(1.0)
            self._ok(b"slow done")
        elif self.path == "/huge":
            self._ok(b"x" * 600_000)
        elif self.path == "/missing":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/echo":
            # Reflect the request's auth-relevant headers back as JSON so
            # tests can prove cookie/bearer/custom headers are sent.
            body = json.dumps(
                {
                    "cookie": self.headers.get("Cookie", ""),
                    "authorization": self.headers.get("Authorization", ""),
                    "x_api_key": self.headers.get("X-Api-Key", ""),
                }
            ).encode()
            self._ok(body)
        else:
            self._ok(f"hello path={self.path}".encode())

    def _ok(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - silence
        pass


@pytest.fixture(scope="module")
def server_url():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_grab_returns_normalized(server_url):
    settings = Settings(request_delay=0.0, http_timeout=5)
    r = grab(f"{server_url}/about", settings=settings)
    assert r.ok is True
    assert r.status_code == 200
    assert "about" in r.text
    assert r.headers["Content-Type"] == "text/html"


def test_grab_respects_user_agent(server_url):
    settings = Settings(request_delay=0.0, http_timeout=5)
    session = build_session(settings)
    assert session.headers["User-Agent"]  # non-empty


def test_http_error_raises(server_url):
    from requests import HTTPError

    with pytest.raises(HTTPError):
        grab(f"{server_url}/missing", settings=Settings(request_delay=0.0))


def test_huge_response_truncated(server_url):
    settings = Settings(request_delay=0.0, http_timeout=5)
    r = grab(f"{server_url}/huge", settings=settings)
    assert len(r.text) <= 512_000 + 64  # ~truncated cap
    assert r.text.endswith("...") or "truncated" in r.text


def test_get_with_delay(server_url):
    import time

    settings = Settings(request_delay=0.05, http_timeout=5)
    t0 = time.monotonic()
    get_with_delay(f"{server_url}/about", settings=settings)
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.04


def test_absolute_url():
    assert absolute_url("http://x.com/a", "/b") == "http://x.com/b"
    assert absolute_url("http://x.com/a/", "c") == "http://x.com/a/c"
    assert absolute_url("http://x.com", "http://other.com/z") == "http://other.com/z"


def test_response_ok_property():
    r = Response(status_code=200, url="u", headers={}, text="t", content=b"")
    assert r.ok
    assert not Response(status_code=404, url="u", headers={}, text="", content=b"").ok


# ---------------------------------------------------------------------------
# Authenticated scanning: auth_request_headers / build_session / grab
# ---------------------------------------------------------------------------


def test_auth_request_headers_builds_expected():
    s = Settings(
        auth_cookie="session=abc",
        auth_bearer="tok123",
        auth_header="X-Api-Key: 9876",
    )
    assert auth_request_headers(s) == {
        "Cookie": "session=abc",
        "Authorization": "Bearer tok123",
        "X-Api-Key": "9876",
    }


def test_auth_request_headers_empty_without_auth():
    assert auth_request_headers(Settings()) == {}


def test_auth_request_headers_ignores_malformed():
    # No ':' -> not a header; must not produce a junk entry.
    assert auth_request_headers(Settings(auth_header="NoColonHere")) == {}
    # Empty name -> ignored.
    assert auth_request_headers(Settings(auth_header=": value")) == {}


def test_build_session_applies_auth_headers():
    s = Settings(
        auth_cookie="session=abc",
        auth_bearer="tok123",
        auth_header="X-Api-Key: 9876",
    )
    session = build_session(s)
    assert session.headers["Cookie"] == "session=abc"
    assert session.headers["Authorization"] == "Bearer tok123"
    assert session.headers["X-Api-Key"] == "9876"
    # No auth configured -> no auth headers on the session.
    plain = build_session(Settings())
    assert "Cookie" not in plain.headers
    assert "Authorization" not in plain.headers


def test_grab_sends_auth_headers(server_url):
    s = Settings(
        request_delay=0.0,
        http_timeout=5,
        auth_cookie="session=abc",
        auth_bearer="tok123",
        auth_header="X-Api-Key: 9876",
    )
    r = grab(f"{server_url}/echo", settings=s)
    body = json.loads(r.text)
    assert body["cookie"] == "session=abc"
    assert body["authorization"] == "Bearer tok123"
    assert body["x_api_key"] == "9876"


def test_grab_without_auth_sends_none(server_url):
    r = grab(f"{server_url}/echo", settings=Settings(request_delay=0.0, http_timeout=5))
    body = json.loads(r.text)
    assert body["cookie"] == ""
    assert body["authorization"] == ""