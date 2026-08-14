"""Tests for the Vulnerable and Outdated Components (A06) detector."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.outdated import OutdatedDetector


class Handler(BaseHTTPRequestHandler):
    # Silence the stdlib's own banner (BaseHTTP/0.6 Python/x.y) so only the
    # headers the test controls are visible to the detector.
    server_version = ""
    sys_version = ""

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
        if self.path == "/versioned":
            self._send("ok", {"Server": "nginx/1.18.0", "X-Powered-By": "Express/4.18.2"})
        elif self.path == "/product-only":
            self._send("ok", {"Server": "Apache"})
        elif self.path == "/anonymous":
            self._send("ok", {"Server": "nginx"})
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
    return OutdatedDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET")


def test_versioned_banners_flagged(url, det):
    findings = det.scan(ep(url + "/versioned"))
    assert len(findings) == 1
    f = findings[0]
    comps = f.raw.get("disclosed_components")
    assert len(comps) == 2
    for c in comps:
        assert c["has_version"] is True
    assert f.category == "outdated"
    assert f.owasp == "A06"


def test_product_only_flagged_info(url, det):
    findings = det.scan(ep(url + "/product-only"))
    assert len(findings) == 1
    comps = findings[0].raw.get("disclosed_components")
    assert len(comps) == 1
    assert comps[0]["known_product"] is True
    assert comps[0]["has_version"] is False


def test_anonymous_bare_server_flagged_as_known_product(url, det):
    # "nginx" alone (no version) is still a known product banner -> flagged.
    findings = det.scan(ep(url + "/anonymous"))
    assert len(findings) == 1
    comps = findings[0].raw.get("disclosed_components")
    assert comps[0]["known_product"] is True
    assert comps[0]["has_version"] is False


def test_no_banner_no_findings(url, det):
    assert det.scan(ep(url + "/")) == []


def test_fetch_failure_returns_empty(url, det, monkeypatch):
    def boom(*a, **k):
        return None

    monkeypatch.setattr(det, "fetch", boom)
    assert det.scan(ep(url + "/versioned")) == []
