"""Tests for the detection engine: end-to-end orchestration + dedup + JSON I/O."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from src.config import Settings
from src.detection_engine import (
    run_detection,
    run_detection_from_file,
    summarize,
    _dedupe,
)
from src.models import Endpoint
from src.orchestrator import ENDPOINTS_SCHEMA_VERSION, load_endpoints, CrawlOrchestrator


class EchoHandler(BaseHTTPRequestHandler):
    """Combined fixture exercising all detector categories in one process."""
    def _send(self, body: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html" if b"<" in body else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a, **k):
        pass

    def do_GET(self):
        p = urlparse(self.path)
        qs = parse_qs(p.query)
        if p.path == "/reflect":
            payload = qs.get("q", [""])[0]
            self._send(f"<html><body>you searched: {payload}</body></html>".encode())
        elif p.path == "/err":
            val = qs.get("id", [""])[0]
            if val and val[0] == "'":
                self._send(b"<html>Database error: OperationalError: sqlite3 unterminated quote</html>", 500)
            else:
                self._send(b"<html>OK 1</html>")
        elif p.path == "/profile":
            uid = qs.get("id", [""])[0]
            self._send(f"<html><h1>Profile of user #{uid}</h1><p>email: u[uid]@example.com</p></html>".encode())
        elif p.path == "/safe":
            self._send(b"<html>Hello</html>")
        else:
            self._send(b"", 404)


@pytest.fixture(scope="module")
def echo_server():
    srv = HTTPServer(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def ep(url: str) -> Endpoint:
    qkeys = list(parse_qs(urlparse(url).query).keys())
    return Endpoint(url=url, method="GET", params=qkeys)


def test_run_detection_against_echo_server(echo_server):
    base = echo_server
    settings = Settings(request_delay=0.0)
    endpoints = [
        ep(f"{base}/reflect?q=hi"),
        ep(f"{base}/err?id=1"),
        ep(f"{base}/profile?id=1"),
        ep(f"{base}/safe"),
    ]
    findings = run_detection(endpoints, settings=settings)
    cats = {f.category for f in findings}
    assert "xss" in cats
    assert "sqli" in cats
    # IDOR may fire on /profile (no auth) — accept either result but
    # ensure the field shape is consistent if it does.
    assert all(f.url.startswith("http") for f in findings)
    assert all(0.0 <= f.confidence <= 1.0 for f in findings)


def test_run_detection_category_filter(echo_server):
    base = echo_server
    settings = Settings(request_delay=0.0)
    endpoints = [ep(f"{base}/reflect?q=hi"), ep(f"{base}/err?id=1")]
    findings = run_detection(endpoints, settings=settings, categories=["xss"])
    assert findings
    assert all(f.category == "xss" for f in findings)


def test_run_detection_max_endpoints_budget(echo_server):
    """max_detect_endpoints caps how many endpoints get probed."""
    base = echo_server
    settings = Settings(request_delay=0.0, max_detect_endpoints=1)
    endpoints = [
        ep(f"{base}/reflect?q=hi"),   # XSS would fire here
        ep(f"{base}/err?id=1"),       # SQLi would fire here
    ]
    findings = run_detection(endpoints, settings=settings)
    # Only the FIRST endpoint is probed; /err must never be reached.
    assert all(f.url == f"{base}/reflect?q=hi" for f in findings)


def test_run_detection_budget_zero_is_unlimited(echo_server):
    """max_detect_endpoints=0 (default) probes everything."""
    base = echo_server
    settings = Settings(request_delay=0.0)
    endpoints = [ep(f"{base}/reflect?q=hi"), ep(f"{base}/err?id=1")]
    findings = run_detection(endpoints, settings=settings)
    urls = {f.url for f in findings}
    assert {f"{base}/reflect?q=hi", f"{base}/err?id=1"} <= urls


def test_dedupe_keeps_highest_confidence(echo_server):
    base = echo_server
    settings = Settings(request_delay=0.0)
    endpoints = [ep(f"{base}/reflect?q=hi")]
    findings = run_detection(endpoints, settings=settings, categories=["xss"])
    # Same (category, url, param) emitted multiple times → one kept
    assert len(findings) == 1
    # Helper: if we feed two findings, dedupe wins
    from src.vuln_models import Finding
    a = Finding(name="XSS", category="xss", url=base + "/r?q=1", param="q", confidence=0.5)
    b = Finding(name="XSS", category="xss", url=base + "/r?q=1", param="q", confidence=0.9)
    out = _dedupe([a, b])
    assert len(out) == 1
    assert out[0].confidence == 0.9


def test_run_detection_from_file_writes_findings_json(echo_server, tmp_path):
    base = echo_server
    settings = Settings(request_delay=0.0)
    endpoints = [ep(f"{base}/reflect?q=hi")]
    # Use the orchestrator's save helper so we exercise the wrapped schema.
    orch = CrawlOrchestrator(settings)
    endpoints_path = tmp_path / "endpoints.json"
    orch.save_results(endpoints, endpoints_path)

    out_path = tmp_path / "findings.json"
    report = run_detection_from_file(endpoints_path, out_path, settings=settings, categories=["xss"])
    assert out_path.exists()
    raw = json.loads(out_path.read_text())
    assert raw["schema_version"] == "1.0"
    assert raw["endpoints_schema_version"] == ENDPOINTS_SCHEMA_VERSION
    assert raw["endpoint_count"] == 1
    assert raw["finding_count"] >= 1
    assert all("category" in f for f in raw["findings"])


def test_load_endpoints_accepts_legacy_bare_list(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps([{"url": "http://a/x", "method": "GET", "params": []}]))
    eps = load_endpoints(legacy)
    assert len(eps) == 1 and eps[0].url == "http://a/x"


def test_summarize_empty_and_populated():
    empty = {"endpoint_count": 5, "finding_count": 0, "findings": []}
    assert "0 vulnerabilities" in summarize(empty)
    populated = {
        "endpoint_count": 5,
        "finding_count": 2,
        "findings": [{"category": "xss"}, {"category": "sqli"}],
    }
    s = summarize(populated)
    assert "xss=1" in s and "sqli=1" in s


def test_load_endpoints_rejects_unknown_shape(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"oops": True}))
    with pytest.raises(ValueError):
        load_endpoints(bad)


def test_buggy_detector_does_not_crash_run(echo_server, monkeypatch):
    """A detector that raises should produce a diagnostic finding, not 0 results."""
    from src.detectors.base import Detector, XSS
    from src.detectors import registry as reg

    class CrashingDetector(Detector):
        name = "Crash"
        category = XSS
        def scan(self, endpoint): raise RuntimeError("boom")

    # Register the crashing detector under a fresh category so we don't
    # disturb the real registered detectors.
    reg._REGISTRY["crash"] = CrashingDetector

    base = echo_server
    findings = run_detection(
        [ep(f"{base}/reflect?q=hi")],
        settings=Settings(request_delay=0.0),
        categories=["crash"],
    )
    # The engine's exception handler converts the crash into a diagnostic Finding.
    assert any("raised" in f.description and "boom" in f.description for f in findings)

    # Cleanup so subsequent tests are not affected.
    reg._REGISTRY.pop("crash", None)