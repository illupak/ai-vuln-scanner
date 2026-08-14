"""Tests for the Identification and Authentication Failures (A07) detector."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.auth import AuthDetector


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: str, headers: dict | None = None):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        if self.path == "/bare-cookie":
            self._send("ok", {"Set-Cookie": "session=abc123; Path=/"})
        elif self.path == "/good-cookie":
            self._send(
                "ok",
                {"Set-Cookie": "session=abc123; Path=/; HttpOnly; SameSite=Lax"},
            )
        else:
            self._send("ok")


@pytest.fixture(scope="module")
def url():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def det():
    return AuthDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET")


def test_bare_cookie_flags_httponly_and_samesite(url, det):
    findings = det.scan(ep(url + "/bare-cookie"))
    assert len(findings) == 1
    f = findings[0]
    issues = f.raw.get("cookie_issues")
    assert len(issues) == 1
    assert issues[0]["cookie"] == "session"
    assert set(issues[0]["flags_missing"]) == {"HttpOnly", "SameSite"}
    assert f.category == "auth"
    assert f.owasp == "A07"


def test_good_cookie_no_findings(url, det):
    assert det.scan(ep(url + "/good-cookie")) == []


def test_no_cookie_no_findings(url, det):
    assert det.scan(ep(url + "/")) == []


def test_fetch_failure_returns_empty(url, det, monkeypatch):
    def boom(*a, **k):
        return None

    monkeypatch.setattr(det, "fetch", boom)
    assert det.scan(ep(url + "/bare-cookie")) == []
