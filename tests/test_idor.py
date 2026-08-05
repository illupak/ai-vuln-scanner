"""Tests for the IDOR detector against a local fixture server."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.idor import IdorDetector


# Sample resources with different sizes — simulates user objects of
# varying data volumes, exactly as a real API would return.
RESOURCES = {
    "1": "Name: Alice. Email: alice@example.com",
    "2": "Name: Bob. Email: bob@example.com",
    "3": "Name: Carol. Email: carol@example.com",
}


class IdorHandler(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a, **k):
        pass

    def do_GET(self) -> None:
        parts = urlparse(self.path)
        if parts.path == "/user":
            q = parse_qs(parts.query)
            uid = q.get("id", [""])[0]
            if uid in RESOURCES:
                self._send(RESOURCES[uid])
            elif uid == "999":
                self._send("", 404)  # not found
            else:
                self._send("Forbidden", 403)
        else:
            self._send("", 404)


@pytest.fixture
def server_url():
    srv = HTTPServer(("127.0.0.1", 0), IdorHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def ep(url: str) -> Endpoint:
    qkeys = list(parse_qs(urlparse(url).query).keys())
    return Endpoint(url=url, method="GET", params=qkeys)


def test_idor_detects_no_authz_on_user_id(server_url):
    det = IdorDetector(Settings(request_delay=0.0))
    findings = det.scan(ep(server_url + "/user?id=1"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "idor"
    assert f.param == "id"
    assert "1" in str(f.raw.get("tested_id"))


def test_idor_skips_403_response(server_url):
    det = IdorDetector(Settings(request_delay=0.0))
    # /user?id=42 returns 403 — auth challenge, not IDOR.
    findings = det.scan(ep(server_url + "/user?id=42"))
    assert findings == []


def test_idor_skips_non_id_param(server_url):
    det = IdorDetector(Settings(request_delay=0.0))
    findings = det.scan(ep(server_url + "/user?name=alice"))
    # 'name' is not an ID-like param
    assert findings == []


def test_idor_id_patterns():
    helper = IdorDetector._is_id_like  # type: ignore[attr-defined]
    assert helper("id")
    assert helper("user_id")
    assert helper("UID")
    assert helper("orderId")
    assert not helper("q")
    assert not helper("search")


def test_idor_registered():
    from src.detectors.registry import registered_categories
    assert "idor" in registered_categories()