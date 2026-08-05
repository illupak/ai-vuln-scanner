"""Tests for the SSRF detector against a local fixture + callback server."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
import urllib3
from urllib3.util.retry import Retry

from src.config import Settings
from src.models import Endpoint
from src.detectors.ssrf import SsrfDetector, start_callback_server
from src.http_client import build_session


class ProxyHandler(BaseHTTPRequestHandler):
    """Target fixture: a vulnerable endpoint that *fetches* the URL passed in
    `?url=` and returns the body (or a marker if the fetch fails)."""

    def _send(self, body: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a, **k):
        pass

    def do_GET(self) -> None:
        parts = urlparse(self.path)
        if parts.path == "/proxy":
            target = parse_qs(parts.query).get("url", [""])[0]
            if not target:
                self._send(b"no url")
                return
            try:
                # Use requests to fetch (matches what a real backend would do)
                import requests
                r = requests.get(target, timeout=2)
                self._send(b"fetched:" + r.content[:200])
            except Exception:
                self._send(b"fetch-failed")
        elif parts.path == "/safe":
            self._send(b"safe response")
        else:
            self._send(b"", 404)


@pytest.fixture
def target_server():
    srv = HTTPServer(("127.0.0.1", 0), ProxyHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def callback():
    base, srv, received = start_callback_server()
    yield base, received
    srv.shutdown()


def ep(url: str) -> Endpoint:
    qkeys = list(parse_qs(urlparse(url).query).keys())
    return Endpoint(url=url, method="GET", params=qkeys)


def test_ssrf_detects_callback_fetched(target_server, callback):
    base, received = callback
    det = SsrfDetector(Settings(request_delay=0.0), session=build_session(
        Settings(request_delay=0.0), retry_statuses=(429, 502, 503, 504)))
    det.callback_base = base
    findings = det.scan(ep(f"{target_server}/proxy?url=https://safe.example.com"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "ssrf"
    assert f.param == "url"
    assert "fetched" in f.description.lower() or "callback" in f.description.lower()
    # The callback server received at least one request
    assert len(received) >= 1


def test_ssrf_no_finding_when_param_not_url_like(target_server, callback):
    base, _ = callback
    det = SsrfDetector(Settings(request_delay=0.0))
    det.callback_base = base
    findings = det.scan(ep(f"{target_server}/safe?name=alice"))
    assert findings == []


def test_ssrf_is_url_param_helper():
    helper = SsrfDetector._is_url_param  # type: ignore[attr-defined]
    assert helper("url")
    assert helper("redirect_uri")
    assert helper("image_url")
    assert helper("anyurl")
    assert not helper("q")
    assert not helper("name")


def test_ssrf_registered():
    from src.detectors.registry import registered_categories
    assert "ssrf" in registered_categories()


def test_ssrf_evidence_centers_on_token():
    body = "blah blah blah " + "X" * 400 + " TOKEN123 end"
    snippet = SsrfDetector._evidence(body, "TOKEN123")  # type: ignore[attr-defined]
    assert "TOKEN123" in snippet
    assert len(snippet) <= 240