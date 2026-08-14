"""Tests for the Security Misconfiguration (A05) detector."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.misconfig import MisconfigDetector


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
        if self.path == "/bare":
            self._send("<div>no security headers</div>")
        elif self.path == "/secured":
            self._send(
                "<div>secure</div>",
                {
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )
        else:
            self._send("<div>partial</div>", {"X-Frame-Options": "SAMEORIGIN"})


@pytest.fixture(scope="module")
def url():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def det():
    return MisconfigDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET")


def test_bare_endpoint_flags_all_headers(url, det):
    findings = det.scan(ep(url + "/bare"))
    assert len(findings) == 1
    f = findings[0]
    missing = f.raw.get("missing_headers")
    assert "Content-Security-Policy" in missing
    assert "X-Frame-Options" in missing
    assert "X-Content-Type-Options" in missing
    assert "Referrer-Policy" in missing
    # HSTS not flagged over plain HTTP.
    assert "Strict-Transport-Security" not in missing
    assert f.category == "misconfig"
    assert f.owasp == "A05"


def test_secured_endpoint_no_findings(url, det):
    assert det.scan(ep(url + "/secured")) == []


def test_partial_endpoint_only_flags_missing(url, det):
    findings = det.scan(ep(url + "/partial"))
    assert len(findings) == 1
    missing = findings[0].raw.get("missing_headers")
    assert "X-Frame-Options" not in missing
    assert "Content-Security-Policy" in missing


def test_fetch_failure_returns_empty(url, det, monkeypatch):
    def boom(*a, **k):
        return None

    monkeypatch.setattr(det, "fetch", boom)
    assert det.scan(ep(url + "/bare")) == []
