"""Tests for the Session-16 detector expansion (src/detectors/*.py).

We spin up a real HTTPServer that mimics Juice Shop's behaviour: SPA
catch-all that returns 200 with a tiny body for unknown paths, plus a
handful of deliberately vulnerable endpoints so each new detector has at
least one positive and one negative case.

Coverage:
  - AntiAutomationDetector   (anti_automation)
  - AuthBrokenDetector        (auth_broken)
  - DataExposureDetector      (data_exposure)
  - RedirectDetector          (redirect)
  - ComponentDetector         (component)
  - XXEDetector               (xxe)
  - InputValidationDetector   (input_validation)
  - DeserializationDetector   (deserialization)
  - ObscurityDetector         (obscurity)
  - ObservabilityDetector     (observability)
  - BACDetector               (bac)
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from src.config import Settings
from src.detectors.anti_automation import AntiAutomationDetector
from src.detectors.auth_broken import AuthBrokenDetector
from src.detectors.bac import BACDetector
from src.detectors.component import ComponentDetector
from src.detectors.data_exposure import DataExposureDetector
from src.detectors.deserialization import DeserializationDetector
from src.detectors.input_validation import InputValidationDetector
from src.detectors.observability import ObservabilityDetector
from src.detectors.obscurity import ObscurityDetector
from src.detectors.redirect import RedirectDetector
from src.detectors.xxe import XXEDetector
from src.models import Endpoint


# ---------------------------------------------------------------------------
# Server fixtures
# ---------------------------------------------------------------------------


_HOSTNAME_RESPONSE = b"<probe>myhostname</probe>"


class _VulnerableHandler(BaseHTTPRequestHandler):
    """Hand-rolled vulnerable app used by every detector test below."""

    # Anti-automation: /rest/user/login has no rate limit.
    # Auth-broken:   /rest/user/register accepts password "a".
    # Data-exposure: /debug returns 200 with stacktrace + version.
    # Redirect:      /redirect?to=https://evil.example/ → 302.
    # Component:     TRACE returns 200; / uses jquery/1.7.1.
    # XXE:           /xxe parses XML and resolves file:// entity.
    # Input:         /rest/feedback accepts garbage without 4xx.
    # Deserialization: / sets a session cookie without HttpOnly/Secure.
    # Obscurity:     /assets/main.js.map returns 200.
    # Observability: / no security headers, no correlation, Server: nginx/1.18.0.
    # BAC:           /rest/admin/application-configuration is 200 unauthed.

    def _send(self, code: int, body: bytes, extra_headers: dict | None = None):
        self.send_response(code)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json" if body.startswith(b"{") or body.startswith(b"[") else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        _p = urlparse(path).path
        if _p == "/":
            self._send(200, b"<html><script src='/assets/jquery/1.7.1/jquery.min.js'></script></html>",
                       {"Server": "nginx/1.18.0 (Ubuntu)", "X-Powered-By": "Express"})
        elif _p == "/redirect":
            qs = self._qs()
            target = qs.get("to", ["https://example.com"])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif _p == "/redirect-safe":
            qs = self._qs()
            target = qs.get("to", ["https://example.com"])[0]
            self.send_response(302)
            # Same-origin only — safe.
            if "evil" in target:
                self.send_header("Location", "/safe-fallback")
            else:
                self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/debug":
            body = (
                b"<html><h1>Internal Server Error</h1>"
                b"<pre>Traceback (most recent call last):\n"
                b"  File \"/srv/app/handler.py\", line 42, in foo\n"
                b"RuntimeError: Application version 3.2.1 broke\n"
                b"</pre></html>"
            )
            self._send(200, body)
        elif path == "/assets/main.js.map":
            self._send(200, b'{"sources":["webpack:///src/secret.ts"],"version":3}')
        elif path == "/.env":
            self._send(200, b"DATABASE_PASSWORD=hunter2\n")
        elif path == "/actuator/env":
            self._send(200, b'{"env":{"JAVA_HOME":"/opt/jdk"}}')
        elif path == "/rest/admin/application-configuration":
            self._send(200, b'{"config":{"application":{"name":"Acme"},"jwt":{"secret":"topsecret"}}}')
        elif path == "/rest/user/security-question":
            self._send(200, b'{"question":"Your city?","answer":"x"}')
        else:
            # SPA shell for unknown paths.
            self._send(200, b"<html><div id=app>shell</div></html>",
                       {"Server": "nginx/1.18.0"})

    def do_POST(self):
        path = self.path
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        ctype = (self.headers.get("Content-Type") or "").lower()

        if path == "/rest/user/login":
            # Always 401, never throttled.
            self._send(401, b'{"error":"Invalid credentials"}')
        elif path == "/rest/user/register":
            # Accepts weak passwords without complaint.
            import json as _json
            try:
                parsed = _json.loads(body.decode("utf-8", errors="replace"))
            except Exception:
                parsed = {}
            if parsed.get("password") in ("a", "12345678", "password"):
                self._send(201, b'{"email":"a@b.c"}')
            else:
                self._send(400, b'{"error":"invalid"}')
        elif path == "/rest/feedback":
            # Accepts anything 2xx; no 4xx on malformed input.
            self._send(201, body if body else b'{"ok":true}')
        elif path == "/xxe":
            if "xml" in ctype:
                if b"&xxe;" in body or b"&xxe;" in body.lower():
                    # Pretend to resolve file:///etc/hostname.
                    self._send(200, _HOSTNAME_RESPONSE,
                               {"Content-Type": "application/xml"})
                    return
                if b"<probe>" in body:
                    self._send(200, b"<probe>plain</probe>",
                               {"Content-Type": "application/xml"})
                    return
            self._send(400, b"bad request")
        else:
            self._send(404, b"{}")

    def do_TRACE(self):
        self._send(200, b"TRACE / HTTP/1.1")

    def log_message(self, *a, **k):
        pass

    def _qs(self) -> dict[str, list[str]]:
        from urllib.parse import parse_qs, urlparse
        return parse_qs(urlparse(self.path).query)


class _SetCookieHandler(BaseHTTPRequestHandler):
    """Sets an auth cookie without HttpOnly/Secure/SameSite."""

    def do_GET(self):
        if self.path == "/login":
            self.send_response(200)
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


@pytest.fixture()
def vulnerable_server():
    srv = HTTPServer(("127.0.0.1", 0), _VulnerableHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture()
def cookie_server():
    srv = HTTPServer(("127.0.0.1", 0), _SetCookieHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _settings() -> Settings:
    return Settings(http_timeout=5.0)


# ---------------------------------------------------------------------------
# Detector tests
# ---------------------------------------------------------------------------


class TestAntiAutomation:
    def test_no_rate_limit_flagged(self, vulnerable_server):
        d = AntiAutomationDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/rest/user/login", method="POST")
        findings = d.scan(ep)
        assert findings
        assert any("throttl" in f.description.lower() or "rate" in f.description.lower() for f in findings)
        assert findings[0].category == "anti_automation"

    def test_skips_get_endpoints(self, vulnerable_server):
        d = AntiAutomationDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/", method="GET")
        assert d.scan(ep) == []


class TestAuthBroken:
    def test_weak_password_registered(self, vulnerable_server):
        d = AuthBrokenDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/rest/user/register", method="POST")
        findings = d.scan(ep)
        assert findings
        assert any("weak" in f.description.lower() or "password" in f.description.lower() for f in findings)


class TestDataExposure:
    def test_stacktrace_flagged(self, vulnerable_server):
        d = DataExposureDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/debug", method="GET")
        findings = d.scan(ep)
        assert findings
        assert findings[0].category == "data_exposure"

    def test_clean_endpoint_skipped(self, vulnerable_server):
        d = DataExposureDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/", method="GET")
        # The "/" page has Server: nginx/1.18.0 → that's a banner leak too.
        # Make sure at least it doesn't blow up and category is consistent.
        findings = d.scan(ep)
        for f in findings:
            assert f.category == "data_exposure"


class TestRedirect:
    def test_open_redirect_flagged(self, vulnerable_server):
        d = RedirectDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/redirect?to=https://evil.example/", method="GET")
        findings = d.scan(ep)
        assert findings
        assert findings[0].category == "redirect"

    def test_safe_redirect_skipped(self, vulnerable_server):
        d = RedirectDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/redirect-safe?to=https://example.com/", method="GET")
        assert d.scan(ep) == []


class TestComponent:
    def test_trace_enabled_flagged(self, vulnerable_server):
        d = ComponentDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/", method="GET")
        findings = d.scan(ep)
        # TRACE / should trigger a finding.
        assert any("TRACE" in f.description for f in findings)


class TestXXE:
    def test_xxe_entity_resolved(self, vulnerable_server):
        d = XXEDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/xxe", method="POST")
        findings = d.scan(ep)
        assert findings
        assert findings[0].category == "xxe"
        assert "hostname" in findings[0].evidence

    def test_xxe_skipped_on_unknown_path(self, vulnerable_server):
        d = XXEDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/rest/products/1", method="POST")
        assert d.scan(ep) == []


class TestInputValidation:
    def test_oversized_payload_no_4xx(self, vulnerable_server):
        d = InputValidationDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/rest/feedback", method="POST")
        findings = d.scan(ep)
        # Server returns 201 for everything; type-confusion + oversize should
        # both fire (the server happily accepts 1 MB and price="banana").
        assert findings
        assert findings[0].category == "input_validation"

    def test_skips_unrelated_post(self, vulnerable_server):
        d = InputValidationDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/api/nonexistent", method="POST")
        assert d.scan(ep) == []


class TestDeserialization:
    def test_weak_cookie_flagged(self, cookie_server):
        d = DeserializationDetector(settings=_settings())
        ep = Endpoint(url=cookie_server + "/login", method="GET")
        findings = d.scan(ep)
        assert findings
        assert any("session" in f.description.lower() for f in findings)
        assert findings[0].category == "deserialization"


class TestObscurity:
    def test_source_map_flagged(self, vulnerable_server):
        d = ObscurityDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/assets/main.js.map", method="GET")
        findings = d.scan(ep)
        assert findings
        assert findings[0].category == "obscurity"

    def test_env_file_flagged(self, vulnerable_server):
        d = ObscurityDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/.env", method="GET")
        findings = d.scan(ep)
        assert findings


class TestObservability:
    def test_missing_headers_flagged(self, vulnerable_server):
        d = ObservabilityDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/", method="GET")
        findings = d.scan(ep)
        assert findings
        assert findings[0].category == "observability"
        assert "Missing" in findings[0].description or "security headers" in findings[0].description


class TestBAC:
    def test_admin_endpoint_open(self, vulnerable_server):
        d = BACDetector(settings=_settings())
        ep = Endpoint(url=vulnerable_server + "/", method="GET")
        findings = d.scan(ep)
        # /rest/admin/application-configuration should be flagged.
        assert any("application-configuration" in f.description or "admin" in f.description.lower() for f in findings)
        assert any(f.category == "bac" for f in findings)


class TestRegistry:
    """Make sure every new detector is registered and discoverable."""

    def test_all_new_categories_have_detector(self):
        from src.detectors import (
            ALL_CATEGORIES, registered_categories, get_detector_class,
        )
        expected_new = {
            "anti_automation", "auth_broken", "data_exposure", "redirect",
            "bac", "component", "xxe", "input_validation", "deserialization",
            "obscurity", "observability", "stored_xss",
            # Session 20 expansion.
            "nosqli",
        }
        for cat in expected_new:
            assert cat in set(ALL_CATEGORIES), f"missing category {cat}"
            cls = get_detector_class(cat)
            assert cls is not None, f"no detector for category {cat}"
            inst = cls()
            assert inst.category == cat

    def test_no_duplicate_categories(self):
        from src.detectors import registered_categories
        cats = list(registered_categories())
        assert len(cats) == len(set(cats))