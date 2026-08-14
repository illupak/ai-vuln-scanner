"""Tests for the sensitive-path detector (src/detectors/path.py)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.detectors.path import PathDetector, SENSITIVE_PATHS
from src.models import Endpoint


class _RootHandler(BaseHTTPRequestHandler):
    """Serves a real /ftp and /admin but returns SPA-shell for everything else."""

    def do_GET(self):
        if self.path == "/ftp":
            body = b"<html><h1>FTP directory listing</h1><pre>secrets.txt</pre></html>"
            self.send_response(200)
        elif self.path == "/admin":
            body = b"<html><h1>Admin Panel</h1><form><input name=pass></form></html>"
            self.send_response(200)
        elif self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /secret\n"
            self.send_response(200)
        else:
            # SPA shell: same size for every unknown path (false-positive trap).
            body = b"<html><div id=app>shell-shell-shell</div></html>"
            self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a, **k):
        pass


@pytest.fixture()
def root_server():
    srv = HTTPServer(("127.0.0.1", 0), _RootHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


class TestPathDetector:
    def test_detects_sensitive_paths(self, root_server):
        det = PathDetector()
        ep = Endpoint(url=root_server + "/", method="GET")
        findings = det.scan(ep)
        urls = {f.url for f in findings}
        assert any(u.endswith("/ftp") for u in urls)
        assert any(u.endswith("/admin") for u in urls)
        # robots.txt is in the probe list but must NOT be reported:
        # it is a public-by-design file, not sensitive.
        assert not any(u.endswith("/robots.txt") for u in urls)
        # SPA-shell paths (e.g. /dashboard) must be filtered out.
        assert not any(u.endswith("/dashboard") for u in urls)
        assert not any(u.endswith("/.git/config") for u in urls)

    def test_skips_non_root_endpoints(self, root_server):
        det = PathDetector()
        ep = Endpoint(url=root_server + "/api/products/1", method="GET")
        assert det.scan(ep) == []

    def test_finding_shape(self, root_server):
        det = PathDetector()
        ep = Endpoint(url=root_server + "/", method="GET")
        findings = det.scan(ep)
        assert findings
        f = findings[0]
        assert f.category == "sensitive"
        assert f.owasp == "A05"
        assert f.param == ""
        assert f.confidence > 0.5
        assert "raw" in f.__dict__ and f.raw["path"]

    def test_sensitive_paths_list_nonempty(self):
        assert len(SENSITIVE_PATHS) >= 15
