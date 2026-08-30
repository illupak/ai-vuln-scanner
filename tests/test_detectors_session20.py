"""Tests for the Session-20 detector improvements.

Covers the manual-method lessons applied in S20:
  1. Server-level aggregation — identical findings on many endpoints merge
     into one finding carrying affected_endpoints (the 54-triplicate fix).
  2. SQLi login-bypass probe (manual V-01) — POST ' OR 1=1-- to login.
  3. Registration role-privesc probe (manual V-03) — POST role=admin.
  4. NoSQLi probe (manual V-07) — $where / $ne on JSON-body endpoints.
  5. CORS wildcard now reported as misconfig (A05), not component (A06).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.detection_engine import _aggregate_server
from src.detectors.auth_broken import AuthBrokenDetector
from src.detectors.bac import BACDetector
from src.detectors.misconfig import MisconfigDetector
from src.detectors.nosqli import NoSqlInjectionDetector
from src.models import Endpoint
from src.vuln_models import Finding


class _Handler(BaseHTTPRequestHandler):
    """A small app with login, register and a NoSQL-ish track endpoint."""

    def _send(self, code: int, body: bytes, headers: dict | None = None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):
        if self.path.startswith("/rest/track-order"):
            self._send(404, b'{"error":"not found"}')
        else:
            self._send(200, b'{"ok":true}')

    def do_POST(self):
        if self.path.startswith("/rest/user/login"):
            # SQLi: ' OR 1=1-- in email → authenticated response.
            import json
            try:
                body = json.loads(self.rfile.read(int(self.headers.get(
                    "Content-Length", 0))))
            except Exception:
                body = {}
            email = body.get("email", "")
            if "OR" in email or "1=1" in email:
                self._send(200, b'{"authentication":{"token":"FAKE-JWT-ADMIN"}}')
            else:
                self._send(401, b'{"error":"Invalid email or password"}')
        elif self.path.startswith("/api/Users"):
            import json
            try:
                body = json.loads(self.rfile.read(int(self.headers.get(
                    "Content-Length", 0))))
            except Exception:
                body = {}
            if body.get("role") == "admin":
                self._send(201, b'{"id":24,"email":"privesc@example.invalid",'
                                 b'"role":"admin"}')
            else:
                self._send(201, b'{"id":25,"email":"x@example.invalid",'
                                 b'"role":"customer"}')
        elif self.path.startswith("/rest/track-order"):
            import json
            try:
                body = json.loads(self.rfile.read(int(self.headers.get(
                    "Content-Length", 0))))
            except Exception:
                body = {}
            if "$ne" in str(body) or "$where" in str(body):
                self._send(200, b'[{"orderId":"A","email":"admin@juice-sh.op"},'
                                 b'{"orderId":"B","email":"user@juice-sh.op"}]')
            else:
                self._send(404, b'{"error":"not found"}')
        else:
            self._send(404, b'{"error":"unknown"}')

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture(scope="module")
def url():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def settings():
    return Settings(request_delay=0.0, http_verify_tls=False)


def ep(url: str, method: str = "GET") -> Endpoint:
    return Endpoint(url=url, method=method)


# ---------------------------------------------------------------------------
# Server-level aggregation
# ---------------------------------------------------------------------------


def test_aggregate_server_merges_identical_server_findings():
    a = Finding(name="Security Misconfiguration", category="misconfig",
                url="http://x/a", confidence=0.7,
                raw={"scope": "server", "sig": "missing-security-headers:CSP"})
    b = Finding(name="Security Misconfiguration", category="misconfig",
                url="http://x/b", confidence=0.6,
                raw={"scope": "server", "sig": "missing-security-headers:CSP"})
    out = _aggregate_server([a, b])
    assert len(out) == 1
    assert out[0].raw["affected_endpoints"] == ["http://x/a", "http://x/b"]
    assert out[0].raw["endpoint_count"] == 2
    assert "affects 2 endpoints" in out[0].description


def test_aggregate_server_keeps_distinct_sigs_separate():
    a = Finding(name="A", category="misconfig", url="http://x/a",
                confidence=0.7,
                raw={"scope": "server", "sig": "sig-one"})
    b = Finding(name="B", category="misconfig", url="http://x/b",
                confidence=0.7,
                raw={"scope": "server", "sig": "sig-two"})
    out = _aggregate_server([a, b])
    assert len(out) == 2


def test_aggregate_server_leaves_endpoint_scoped_alone():
    a = Finding(name="XSS", category="xss", url="http://x/a?q=1", param="q",
                confidence=0.9, raw={})
    out = _aggregate_server([a])
    assert len(out) == 1
    assert "affected_endpoints" not in out[0].raw


def test_aggregate_server_picks_highest_confidence_representative():
    a = Finding(name="A", category="misconfig", url="http://x/a",
                confidence=0.5,
                raw={"scope": "server", "sig": "same"})
    b = Finding(name="B", category="misconfig", url="http://x/b",
                confidence=0.9,
                raw={"scope": "server", "sig": "same"})
    out = _aggregate_server([a, b])
    assert len(out) == 1
    assert out[0].confidence == 0.9


# ---------------------------------------------------------------------------
# SQLi login bypass (manual V-01)
# ---------------------------------------------------------------------------


def test_login_sqli_bypass_detected(url, settings):
    det = AuthBrokenDetector(settings=settings)
    findings = det.scan(ep(url + "/rest/user/login", method="POST"))
    sqli = [f for f in findings if f.category == "sqli"]
    assert sqli, "expected a sqli finding from the login probe"
    assert sqli[0].confidence == 0.9
    assert "OR 1=1" in sqli[0].evidence or "1=1" in sqli[0].evidence
    assert sqli[0].owasp == "A03"


def test_login_sqli_not_flagged_on_clean_login(url, settings):
    # The SQLi probe itself is the trigger; a clean login endpoint that
    # rejects the payload must not fire. Use a path that is NOT login-shaped.
    det = AuthBrokenDetector(settings=settings)
    findings = det.scan(ep(url + "/api/products", method="POST"))
    assert all(f.category != "sqli" for f in findings)


# ---------------------------------------------------------------------------
# Registration role privesc (manual V-03)
# ---------------------------------------------------------------------------


def test_register_privesc_detected(url, settings):
    det = BACDetector(settings=settings)
    findings = det.scan(ep(url + "/api/Users", method="POST"))
    privesc = [f for f in findings if "role" in f.description.lower()]
    assert privesc, "expected a privesc finding on /api/Users"
    assert privesc[0].confidence == 0.9
    assert privesc[0].category == "bac"
    assert privesc[0].owasp == "A01"


def test_register_privesc_skipped_on_non_register_path(url, settings):
    det = BACDetector(settings=settings)
    findings = det.scan(ep(url + "/api/products", method="POST"))
    assert all("role" not in f.description.lower() for f in findings)


# ---------------------------------------------------------------------------
# NoSQLi probe (manual V-07)
# ---------------------------------------------------------------------------


def test_nosqli_detected_on_track_order(url, settings):
    det = NoSqlInjectionDetector(settings=settings)
    findings = det.scan(ep(url + "/rest/track-order", method="POST"))
    assert findings, "expected a NoSQLi finding on track-order"
    assert findings[0].category == "nosqli"
    assert findings[0].owasp == "A03"
    assert "$ne" in findings[0].evidence or "$where" in findings[0].evidence
    assert "admin@juice-sh.op" in findings[0].evidence


def test_nosqli_skips_non_lookup_path(url, settings):
    det = NoSqlInjectionDetector(settings=settings)
    findings = det.scan(ep(url + "/api/products", method="POST"))
    assert findings == []


def test_nosqli_skips_get_when_baseline_not_lookup(url, settings):
    # The fixture's GET /rest/track-order answers 404, so the baseline is
    # not a JSON lookup result — the path-param probe must stay silent.
    det = NoSqlInjectionDetector(settings=settings)
    findings = det.scan(ep(url + "/rest/track-order", method="GET"))
    assert findings == []


# ---------------------------------------------------------------------------
# NoSQLi via path parameter (Juice Shop /rest/track-order/:id style)
# ---------------------------------------------------------------------------


class _PathParamHandler(BaseHTTPRequestHandler):
    """Mimics the Juice Shop trackOrder route: $where from the URL segment."""

    def _send(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):
        import urllib.parse as _up
        seg = _up.unquote(self.path.split("/")[-1])
        if "' || '1'=='1" in seg:
            self._send(200, b'[{"orderId":"A","email":"admin@juice-sh.op"},'
                             b'{"orderId":"B","email":"user@juice-sh.op"}]')
        else:
            self._send(200, b'{"status":"success","data":'
                            b'[{"orderId":"5267-..."}]}')


@pytest.fixture(scope="module")
def pathparam_url():
    srv = HTTPServer(("127.0.0.1", 0), _PathParamHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_nosqli_path_param_detected(pathparam_url, settings):
    det = NoSqlInjectionDetector(settings=settings)
    findings = det.scan(ep(pathparam_url + "/rest/track-order/5267-...",
                           method="GET"))
    assert findings, "expected a path-param NoSQLi finding"
    assert findings[0].category == "nosqli"
    assert "' || '1'=='1" in findings[0].evidence
    assert "admin@juice-sh.op" in findings[0].evidence


def test_nosqli_path_param_silent_on_single_result(url, settings):
    # Fixture answers 404 on GET baseline → no finding (no false positive).
    det = NoSqlInjectionDetector(settings=settings)
    findings = det.scan(ep(url + "/rest/track-order/5267", method="GET"))
    assert findings == []


# ---------------------------------------------------------------------------
# CORS wildcard → misconfig (A05), not component (A06)
# ---------------------------------------------------------------------------


class _CorsHandler(BaseHTTPRequestHandler):
    """Serves ACAO:* on every GET — a server-level CORS misconfiguration."""

    def _send(self, code: int, body: bytes, headers: dict | None = None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):
        self._send(200, b'{"ok":true}',
                   {"Access-Control-Allow-Origin": "*"})


@pytest.fixture(scope="module")
def cors_url():
    srv = HTTPServer(("127.0.0.1", 0), _CorsHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_cors_wildcard_reported_as_misconfig(cors_url, settings):
    det = MisconfigDetector(settings=settings)
    findings = det.scan(ep(cors_url + "/anything"))
    cors = [f for f in findings if "CORS" in f.description]
    assert cors, "expected a CORS finding from the misconfig detector"
    assert all(f.category == "misconfig" for f in cors)
    assert all(f.owasp == "A05" for f in cors)
    assert cors[0].raw.get("sig") == "cors-wildcard"


def test_cors_wildcard_not_reported_as_component(cors_url, settings):
    from src.detectors.component import ComponentDetector
    det = ComponentDetector(settings=settings)
    findings = det.scan(ep(cors_url + "/anything"))
    # The component detector must NOT claim CORS anymore (moved to A05).
    assert all("CORS" not in f.description for f in findings)
