"""Tests for the error-based SQLi detector against a local fixture server."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.sqli import SqliDetector


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        parts = urlparse(self.path)
        q = parse_qs(parts.query).get("id", [""])[0]
        if parts.path == "/safe":
            # Always returns clean output
            self._send(f"<html><body>row count: 1</body></html>")
        elif parts.path == "/err":
            # Returns SQL error iff value contains a single quote
            if "'" in q:
                self._send(
                    "<html><body>DB Error: You have an error in your SQL syntax; "
                    "check the manual that corresponds to your MySQL server "
                    "version for the right syntax to use near 'foo' at line 1</body></html>",
                    status=500,
                )
            else:
                self._send("<html><body>row count: 1</body></html>")
        elif parts.path == "/baseline":
            # SQL error appears in BOTH baseline and injected responses — should be skipped
            self._send(
                "<html><body>FYI: this page always contains the word SQLSTATE somewhere</body></html>"
            )
        else:
            self._send("<html><body>nothing</body></html>")


@pytest.fixture(scope="module")
def url():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def det():
    return SqliDetector(Settings(request_delay=0.0, http_verify_tls=False))


def ep(url: str) -> Endpoint:
    return Endpoint(url=url, method="GET", params=["id"])


def test_safe_endpoint_returns_empty(url, det):
    assert det.scan(ep(url + "/safe?id=1")) == []


def test_err_endpoint_detected(url, det):
    findings = det.scan(ep(url + "/err?id=1"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "sqli"
    assert f.param == "id"
    assert f.confidence >= 0.9
    assert f.raw.get("signature")  # a signature was identified


def test_baseline_with_signature_is_skipped(url, det):
    # /baseline always contains SQLSTATE — the detector must skip it because
    # the baseline already shows the error.
    assert det.scan(ep(url + "/baseline?id=1")) == []


def test_sql_error_in_signature():
    # The detector returns the first matching signature verbatim; this
    # confirms the engine-specific variants are recognized.
    assert "ora-" in SqliDetector._sql_error_in("ORA-00933: SQL command not properly ended")  # type: ignore[attr-defined]
    assert SqliDetector._sql_error_in("OperationalError: sqlite3.OperationalError") == "sqlite3.operationalerror"  # type: ignore[attr-defined]
    assert SqliDetector._sql_error_in("no error here") == ""  # type: ignore[attr-defined]


def test_with_param_preserves_others():
    u = SqliDetector._with_param("http://x/?a=1&b=2", "id", "'")  # type: ignore[attr-defined]
    assert "id=%27" in u  # URL-encoded single quote
    assert "a=1" in u and "b=2" in u


def test_registered():
    from src.detectors import registered_categories, get_detector_class
    assert "sqli" in registered_categories()
    assert get_detector_class("sqli") is SqliDetector