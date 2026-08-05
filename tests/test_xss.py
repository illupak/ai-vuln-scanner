"""Tests for the reflected-XSS detector against a local fixture server."""
import html
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.xss import XssDetector

PAYLOAD = '<img src=x onerror="alert(1)">'


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: str):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        parts = urlparse(self.path)
        q = parse_qs(parts.query).get("q", [""])[0]
        if parts.path == "/echo":
            self._send(f"<div>hello {q}</div>")
        elif parts.path == "/enc":
            self._send(f"<div>hello {html.escape(q)}</div>")
        else:  # /static — never reflects
            self._send("<div>static content</div>")


@pytest.fixture(scope="module")
def url():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def det():
    return XssDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET", params=["q"])


def test_vulnerable_echo_detected(url, det):
    findings = det.scan(ep(url + "/echo?a=1&q=safe"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "xss"
    assert f.param == "q"
    assert f.confidence >= 0.8
    assert PAYLOAD in f.evidence


def test_encoded_input_not_found(url, det):
    findings = det.scan(ep(url + "/enc?a=1&q=safe"))
    assert findings == []


def test_non_reflected_param_not_found(url, det):
    findings = det.scan(ep(url + "/static?a=1&q=safe"))
    assert findings == []


def test_no_query_params_returns_empty(url, det):
    findings = det.scan(Endpoint(url=url + "/echo"))
    assert findings == []


def test_helper_with_param_preserves_other_params():
    from src.detectors.xss import XssDetector as D
    url = D._with_param("http://x/p?a=1&b=2", "a", "VAL")
    assert "a=VAL" in url
    assert "b=2" in url


def test_helper_is_reflected():
    assert XssDetector._is_reflected("<script>x</script>", "a <script>x</script> b")
    assert not XssDetector._is_reflected("<script>x</script>", "a &lt;script&gt;x</script> b")


def test_registered_in_registry():
    from src.detectors import registered_categories, get_detector_class
    assert "xss" in registered_categories()
    assert get_detector_class("xss") is XssDetector