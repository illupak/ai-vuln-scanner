"""Tests for the SqliDetector (error/UNION/boolean/time) against a local
fixture server."""
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote_plus, urlparse

import pytest

from src.config import Settings
from src.models import Endpoint
from src.detectors.sqli import SqliDetector

# URLs that already paid the cold-cache first-hit penalty (/time-cold).
_slow_first_hits: set[str] = set()
# Per-request counter for the dynamic-content endpoint (/blind-dynamic).
_dyn_counter = 0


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
        elif parts.path == "/union":
            # Simulates a UNION-injectable query that never leaks a DB error.
            # A correct column count (3) echoes a distinctive integer token
            # as JSON; wrong counts / normal queries return empty data.
            if "UNION SELECT" in q.upper():
                import re
                m = re.search(r"UNION SELECT ([0-9,]+)--", q)
                if m:
                    cols = m.group(1).split(",")
                    if len(cols) == 3:
                        row = '{"id":%s,"name":%s,"price":%s}' % tuple(cols)
                        self._send('{"status":"success","data":[' + row + "]}", status=200)
                        return
                self._send('{"status":"success","data":[]}', status=200)
                return
            self._send('{"status":"success","data":[]}', status=200)
        elif parts.path == "/union-reflect":
            # App reflects the raw payload (query echo) — must NOT be flagged.
            self._send(f"<html><body>echo: {q}</body></html>", status=200)
        elif parts.path == "/union-reflect-encoded":
            # App reflects the payload percent-encoded with `+` spaces (SPA
            # router catch-all style, e.g. Juice Shop's "Unexpected path").
            # Decoded it contains "UNION SELECT" — must NOT be flagged either.
            self._send(
                f"<html><title>Error: Unexpected path: /x?{quote_plus(q)}</title></html>",
                status=500,
            )
        elif parts.path == "/baseline":
            # SQL error appears in BOTH baseline and injected responses — should be skipped
            self._send(
                "<html><body>FYI: this page always contains the word SQLSTATE somewhere</body></html>"
            )
        elif parts.path == "/time":
            # Time-based injectable: sleep only for MySQL SLEEP( payloads
            # (the first engine in SLEEP_PROBES); everything else is fast.
            if "SLEEP(" in q.upper():
                time.sleep(0.4)
            self._send("<html><body>row count: 1</body></html>")
        elif parts.path == "/timeslow":
            # Slow on EVERY request, including the control injection —
            # the differential guard must refuse to flag. A tiny sleep is
            # enough: the probe can never beat the control by the 0.1s
            # threshold, no matter how slow the endpoint is.
            time.sleep(0.06)
            self._send("<html><body>row count: 1</body></html>")
        elif parts.path == "/time-cold":
            # First request for a given SLEEP( probe URL is slow (cold
            # cache / JIT warm-up), repeats are fast — the confirmation
            # guard must win.
            if "SLEEP(" in q.upper() and self.path not in _slow_first_hits:
                _slow_first_hits.add(self.path)
                time.sleep(0.4)
            self._send("<html><body>row count: 1</body></html>")
        elif parts.path == "/blind":
            # Boolean-blind injectable: FALSE predicates yield a clearly
            # different (longer) body; TRUE and normal queries match.
            if "'1'='2" in q or "1=2" in q:
                self._send(
                    "<html><body>no results found for the given criteria</body></html>"
                )
            else:
                self._send("<html><body>row count: 1</body></html>")
        elif parts.path == "/blind-dynamic":
            # Every response grows by 20 bytes — the stability re-fetch
            # must detect the drift and skip the parameter entirely.
            global _dyn_counter
            _dyn_counter += 1
            self._send(
                f"<html><body>row count: 1{'x' * (20 * _dyn_counter)}</body></html>"
            )
        elif parts.path == "/blind-same":
            # TRUE and FALSE both return the identical body — not injectable.
            self._send("<html><body>row count: 1</body></html>")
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


@pytest.fixture
def det_fast():
    # Threshold lowered so a 0.4s fixture sleep is a clear signal.
    return SqliDetector(
        Settings(request_delay=0.0, http_verify_tls=False, sqli_time_threshold=0.1)
    )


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
    assert det.scan(ep(url + "/baseline?id=")) == []


def test_union_injection_detected(url, det):
    # /union never leaks a DB error but echoes an injected token when the
    # column count is correct — the error-based path stays silent, UNION fires.
    findings = det.scan(ep(url + "/union?id=1"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "sqli"
    assert f.param == "id"
    assert f.confidence >= 0.9
    assert f.raw.get("probe") == "UNION SELECT"
    assert f.raw.get("columns") == 3
    assert f.raw.get("token")  # the distinctive integer token


def test_union_silent_when_not_injectable(url, det):
    # /safe returns clean output and never echoes the token -> no UNION hit.
    assert det.scan(ep(url + "/safe?id=1")) == []


def test_union_query_echo_is_not_flagged(url, det):
    # If the app reflects the raw payload (contains "UNION SELECT"), that is
    # query echo, not UNION execution — must stay FP-averse.
    assert det.scan(ep(url + "/union-reflect?id=x")) == []


def test_union_encoded_reflection_is_not_flagged(url, det):
    # SPA router catch-alls reflect the payload percent-encoded with `+`
    # spaces (Juice Shop "Unexpected path"). unquote_plus must catch it.
    assert det.scan(ep(url + "/union-reflect-encoded?id=x")) == []


def test_time_based_detected(url, det_fast):
    findings = det_fast.scan(ep(url + "/time?id=1"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "sqli"
    assert f.param == "id"
    assert f.confidence == 0.8
    assert f.raw.get("probe") == "TIME_BASED"
    assert f.raw.get("engine") == "mysql"
    assert f.raw.get("sleep_seconds") == 5
    # Differential: the sleep probe must beat the control by the threshold.
    assert f.raw["elapsed"] >= f.raw["control_elapsed"] + 0.1


def test_time_based_silent_when_control_is_slow(url, det_fast):
    # /timeslow is slow on EVERY request, control included — the
    # differential (probe slower than control by threshold) must refuse.
    assert det_fast.scan(ep(url + "/timeslow?id=1")) == []


def test_time_based_silent_on_cold_cache_first_hit(url, det_fast):
    # /time-cold is slow only on the FIRST request per probe URL; the
    # confirmation request is fast — the cold-cache FP guard must win.
    assert det_fast.scan(ep(url + "/time-cold?id=1")) == []


def test_boolean_blind_detected(url, det):
    findings = det.scan(ep(url + "/blind?id=1"))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "sqli"
    assert f.param == "id"
    assert f.confidence == 0.75
    assert f.raw.get("probe") == "BOOLEAN_BLIND"
    assert f.raw.get("pair") == 0
    assert f.raw["false_len"] > f.raw["baseline_len"]
    assert f.raw["true_len"] == f.raw["baseline_len"]


def test_boolean_blind_silent_on_dynamic_content(url, det):
    # /blind-dynamic grows every response by 20 bytes — the stability
    # re-fetch must detect the drift and skip the parameter entirely.
    assert det.scan(ep(url + "/blind-dynamic?id=1")) == []


def test_boolean_blind_silent_when_no_differential(url, det):
    # /blind-same returns the identical body for TRUE and FALSE predicates.
    assert det.scan(ep(url + "/blind-same?id=1")) == []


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