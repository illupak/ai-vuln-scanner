"""Tests for the Cryptographic Failures (A02) detector."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.crypto import CryptoDetector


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
        if self.path == "/cookies":
            self._send("ok", {"Set-Cookie": "session=abc123; Path=/; HttpOnly"})
        elif self.path == "/secure-cookie":
            self._send(
                "ok",
                {"Set-Cookie": "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"},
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
    return CryptoDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET")


def test_loopback_http_not_flagged_as_cleartext(url, det):
    # 127.0.0.1 is a lab host: cleartext is expected, no finding.
    assert det.scan(ep(url + "/")) == []


def test_non_loopback_http_flagged_as_cleartext(det, monkeypatch):
    det.fetch = lambda u, **k: None  # no network needed for the scheme check
    findings = det.scan(ep("http://example.test/"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "crypto"
    assert f.owasp == "A02"
    assert "cleartext" in f.description.lower()


def test_https_cookie_without_secure_flagged(det, monkeypatch):
    class FakeResp:
        status_code = 200
        headers = {"Set-Cookie": "session=abc; Path=/"}

    det.fetch = lambda u, **k: FakeResp()
    findings = det.scan(ep("https://example.test/"))
    assert len(findings) == 1
    assert findings[0].raw.get("cookies_without_secure") == ["session"]


def test_https_cookie_with_secure_not_flagged(det, monkeypatch):
    class FakeResp:
        status_code = 200
        headers = {"Set-Cookie": "session=abc; Path=/; Secure; HttpOnly"}

    det.fetch = lambda u, **k: FakeResp()
    assert det.scan(ep("https://example.test/")) == []


def test_fetch_failure_only_cleartext_finding(det, monkeypatch):
    det.fetch = lambda u, **k: None
    findings = det.scan(ep("http://example.test/"))
    assert len(findings) == 1
