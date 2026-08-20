r"""SQL injection detector (error-based + UNION-based + boolean/time blind).

Error-based strategy (safe, non-destructive):
  1. For every candidate parameter, send a normal request (baseline).
  2. Inject a single quote (`'`) into that parameter and a few engine-
     specific syntax-breakers (e.g. `\\` for MySQL, `'` for Postgres/SQLite,
     `1/0` for divide-by-zero). Compare error response to baseline.
  3. If the response now contains a known DB error signature AND the
     baseline did not, the parameter is flagged.

UNION-based strategy (catches apps that sanitise/hide DB errors):
  1. Send a baseline request for the parameter.
  2. Inject ``<breaker>) UNION SELECT <TOKEN>,<TOKEN>,...,<TOKEN>--``
     with an increasing column count and a single distinctive integer
     token in EVERY projected column. When the column count is correct,
     the injected token is returned verbatim in the (JSON/HTML) response.
  3. If the token appears in the response body but not in the baseline,
     the parameter is UNION-injectable — regardless of whether the app
     ever leaks a raw DB error string. This is read-only and non-destructive.

Boolean-blind strategy (differential, catches filters that return a
uniform error page for ANY injection):
  1. Baseline the parameter, then re-fetch the baseline once: if the
     endpoint body is unstable (captcha/timestamps), skip it.
  2. Inject a TRUE predicate (``' AND '1'='1``) and a FALSE predicate
     (``' AND '1'='2``). If TRUE ≈ baseline but FALSE clearly differs
     (status or body size), the query result is being filtered by our
     injected predicate — boolean-blind injection.

Time-based strategy (catches fully blind sinks that absorb both TRUE
and FALSE identically — the query result never affects the response):
  1. Measure a non-sleeping control injection (``' OR 1=1--``) on the
     parameter.
  2. Inject engine sleep functions (``SLEEP(5)`` / ``pg_sleep(5)`` /
     ``WAITFOR DELAY '0:0:5'``) behind each syntax breaker.
  3. A probe is flagged only if it takes at least
     ``settings.sqli_time_threshold`` seconds LONGER than the control
     (network jitter / server load is the alternative explanation) AND a
     repeat of the same probe is also slow (cold-cache first-hit guard).

All strategies avoid destructive writes (`'; DROP TABLE`) and keep
request counts bounded; time-based runs last because it is the only
technique that deliberately waits.
"""
from __future__ import annotations

from urllib.parse import parse_qs, unquote_plus, urlencode, urlparse, urlunparse

from src.detectors.base import Detector, SQLI, build_session
from src.detectors.registry import register
from src.http_client import Response
from src.models import Endpoint
from src.vuln_models import Finding

# (probe, short label)
PROBES: list[tuple[str, str]] = [
    ("'", "single_quote"),
    ('\\\\', "backslash"),
    ("1/0", "div_by_zero"),
    ("'", "true_single_quote"),  # dup label is fine
    ("') OR ('1'='1", "tautology_balanced"),
]

# Column-count guess range for UNION probing. Most real-world queries
# select < 20 columns; starting at 1 and stepping up keeps requests low.
UNION_MAX_COLUMNS = 20
# SQL syntax breakers tried to close the surrounding query before UNION.
# Ordered: bare quote first (most common), then parenthesised variants.
UNION_BREAKERS: tuple[str, ...] = ("'", "')", "'))", '")')

# How long the injected sleep function sleeps (seconds). Long enough to
# be unambiguous on noisy networks, short enough to not hog the target.
SLEEP_SECONDS = 5
# Time-based blind payload templates, one per common engine. The `{n}`
# literal is substituted at probe time. SQLite has no sleep function, so
# it is absent (boolean-blind still applies there).
SLEEP_PROBES: tuple[tuple[str, str], ...] = (
    ("SLEEP({n})", "mysql"),
    ("pg_sleep({n})", "postgres"),
    ("WAITFOR DELAY '0:0:{n}'", "mssql"),
)
# Boolean-blind differential pairs: (TRUE predicate, FALSE predicate).
# The first two assume string context (the breaker quote closes the
# surrounding literal); the numeric pair works for numeric columns.
BOOLEAN_PAIRS: tuple[tuple[str, str], ...] = (
    ("' AND '1'='1", "' AND '1'='2"),
    ("' OR '1'='1", "' OR '1'='2"),
    ("1 AND 1=1", "1 AND 1=2"),
)

# Case-insensitive substrings that strongly indicate a SQL error from a
# common RDBMS / driver. Kept as small set to avoid false positives.
SQL_ERROR_SIGNATURES: tuple[str, ...] = (
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "mysql_query",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "pg_exec",
    "psql:",
    "sqlite3.operationalerror",
    "sqlite_exception",
    "sqlite_",
    "ora-00933",
    "ora-01756",
    "ora-",
    "sqlstate",
    "syntax error at or near",
    "db2 sql error",
    "[sqlserver]",
    "odbc sql server driver",
    "sql server error",
    "hibernate",
    "sqlalchemy.exc",
    "psycopg2.errors",
    "mysqldb",
    "jdbc.sqle",
    "operationalerror",
)


@register
class SqliDetector(Detector):
    name = "SQL Injection (error-based)"
    category = SQLI

    def __init__(self, settings=None, session=None) -> None:
        # Build a session that does NOT retry on 500 — for SQLi detection
        # the 500 response is the signal we want to read.
        super().__init__(
            settings=settings,
            session=session or build_session(settings, retry_statuses=(429, 502, 503, 504)),
        )

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        params = endpoint.params or self._query_params(endpoint.url)
        
        # If no params found, but looks like an API, try common parameters
        if not params and ("/api/" in endpoint.url.lower() or "/rest/" in endpoint.url.lower()):
            params = ["id", "q", "query", "email", "search"]

        for param in params:
            # Fetch baseline with raise_for_status=False so we can detect
            # cases where the BASELINE returns a 200 with no error AND the
            # injected response is 500 with a SQL error signature.
            baseline = self.fetch(endpoint.url, raise_for_status=False)
            if baseline is None:
                continue
            baseline_err = self._sql_error_in(baseline.text)
            if baseline_err:
                # Baseline already contains SQL errors — skip (can't distinguish).
                continue
            found = False
            for probe, label in PROBES:
                url = self._with_param(endpoint.url, param, probe)
                resp = self.fetch(url, raise_for_status=False)
                if resp is None:
                    continue
                # Skip the probe if it produced an indistinguishable response
                # (same status, same length as baseline).
                same_status = resp.status_code == baseline.status_code
                same_length = abs(len(resp.text) - len(baseline.text)) < 8
                if same_status and same_length:
                    continue
                err = self._sql_error_in(resp.text)
                if err and err != baseline_err:
                    findings.append(
                        self._finding(
                            endpoint,
                            param=param,
                            confidence=0.9,
                            evidence=self._evidence_snippet(resp.text, err),
                            description=(
                                f"Parameter '{param}' triggered an SQL error "
                                f"after injection of `{probe}` "
                                f"(signature: '{err}')."
                            ),
                            raw={"probe": probe, "label": label, "signature": err,
                                 "status": resp.status_code},
                        )
                    )
                    found = True
                    break  # one finding per parameter
            if not found:
                union = self._check_union(endpoint, param, baseline)
                if union is not None:
                    findings.append(union)
                    continue
                blind = self._check_boolean(endpoint, param, baseline)
                if blind is not None:
                    findings.append(blind)
                    continue
                time_f = self._check_time_based(endpoint, param)
                if time_f is not None:
                    findings.append(time_f)
        return findings

    def _check_union(self, endpoint: Endpoint, param: str,
                     baseline: Response) -> Finding | None:
        """Probe for UNION-based SQL injection.

        Injects ``<breaker> UNION SELECT TOKEN,TOKEN,...--`` with an
        increasing column count, using one distinctive integer token in
        every projected column. When the column count matches the
        original query's, the token is echoed verbatim in the response —
        even if the app never leaks a raw DB error string.

        False-positive guard: if the app reflects the payload itself
        (raw ``UNION SELECT`` text in the response), we bail — that is
        query echo, not UNION execution.
        """
        token = self._fresh_token(baseline.text)
        for breaker in UNION_BREAKERS:
            for n in range(1, UNION_MAX_COLUMNS + 1):
                cols = ",".join([str(token)] * n)
                payload = f"{breaker} UNION SELECT {cols}--"
                url = self._with_param(endpoint.url, param, payload)
                resp = self.fetch(url, raise_for_status=False)
                if resp is None:
                    continue
                # The app reflecting the raw payload is query echo, not
                # UNION execution — skip to stay FP-averse. Check the
                # URL-decoded body too: router/error pages (e.g. Juice
                # Shop's "Unexpected path" catch-all) reflect the query
                # string percent-encoded, which would otherwise dodge
                # the guard. unquote_plus handles both %20 and + encodings.
                decoded = unquote_plus(resp.text)
                if "UNION SELECT" in decoded.upper():
                    return None
                if str(token) in resp.text:
                    return self._finding(
                        endpoint,
                        param=param,
                        confidence=0.9,
                        evidence=self._evidence_snippet(resp.text, str(token)),
                        description=(
                            f"Parameter '{param}' is UNION-injectable: "
                            f"`{breaker} UNION SELECT` with {n} columns "
                            f"echoed the injected token."
                        ),
                        raw={"probe": "UNION SELECT", "columns": n,
                             "breaker": breaker, "token": token,
                             "status": resp.status_code},
                    )
        return None

    @staticmethod
    def _fresh_token(baseline_body: str) -> int:
        """A random integer token guaranteed absent from the baseline."""
        import random
        while True:
            token = random.randint(10_000_000, 99_999_999)
            if str(token) not in baseline_body:
                return token

    # ------------------------------------------------------------------
    @staticmethod
    def _similar(a: Response, b: Response, max_len_delta: int = 8) -> bool:
        """True when two responses are indistinguishable (same status,
        near-identical body size) — the FP-averse 'no change' test."""
        return (
            a.status_code == b.status_code
            and abs(len(a.text) - len(b.text)) < max_len_delta
        )

    def _check_boolean(self, endpoint: Endpoint, param: str,
                       baseline: Response) -> Finding | None:
        """Boolean-blind SQLi via TRUE/FALSE predicate differential.

        The baseline is re-fetched once as a stability guard: if the
        endpoint body is unstable (captcha/timestamps), the parameter is
        skipped — any length delta would be noise. Each (TRUE, FALSE)
        predicate pair is then injected; a hit requires TRUE to look like
        the baseline while FALSE clearly differs (status or body size),
        i.e. the query result is being filtered by our predicate.
        """
        b2 = self.fetch(endpoint.url, raise_for_status=False)
        if b2 is None or not self._similar(baseline, b2):
            return None
        for idx, (true_p, false_p) in enumerate(BOOLEAN_PAIRS):
            true_resp = self.fetch(
                self._with_param(endpoint.url, param, true_p),
                raise_for_status=False,
            )
            false_resp = self.fetch(
                self._with_param(endpoint.url, param, false_p),
                raise_for_status=False,
            )
            if true_resp is None or false_resp is None:
                continue
            if self._similar(baseline, true_resp) and not self._similar(baseline, false_resp):
                return self._finding(
                    endpoint,
                    param=param,
                    confidence=0.75,
                    evidence=(
                        f"TRUE `{true_p}` -> HTTP {true_resp.status_code} "
                        f"({len(true_resp.text)} bytes); FALSE `{false_p}` -> "
                        f"HTTP {false_resp.status_code} ({len(false_resp.text)} "
                        f"bytes); baseline {len(baseline.text)} bytes."
                    ),
                    description=(
                        f"Parameter '{param}' responds differently to a TRUE "
                        f"predicate (`{true_p}`) vs a FALSE predicate "
                        f"(`{false_p}`) while the TRUE response matches the "
                        f"baseline — boolean-blind SQL injection."
                    ),
                    raw={"probe": "BOOLEAN_BLIND", "pair": idx,
                         "true_payload": true_p, "false_payload": false_p,
                         "baseline_len": len(baseline.text),
                         "true_len": len(true_resp.text),
                         "false_len": len(false_resp.text),
                         "true_status": true_resp.status_code,
                         "false_status": false_resp.status_code},
                )
        return None

    def _check_time_based(self, endpoint: Endpoint, param: str) -> Finding | None:
        """Time-based blind SQLi via differential latency.

        Measures a fast, non-sleeping control injection (``' OR 1=1--``)
        on the parameter, then injects engine sleep functions behind each
        syntax breaker. A probe is flagged only when BOTH hold:

        1. The probe is at least ``settings.sqli_time_threshold`` seconds
           slower than the control (kills server-load / network-jitter FPs).
        2. A repeat of the identical probe URL is also slow (kills the
           cold-cache first-hit FP — the first request to a fresh URL can
           be slow for JIT/compile reasons unrelated to SQL).

        Runs last in the scan: the only strategy that deliberately makes
        the target wait (SLEEP_SECONDS per injectable hit).
        """
        threshold = float(getattr(self.settings, "sqli_time_threshold", 2.0))
        control_url = self._with_param(endpoint.url, param, "' OR 1=1--")
        control = self.fetch(control_url, raise_for_status=False)
        if control is None:
            return None
        control_elapsed = control.elapsed
        for breaker in UNION_BREAKERS:
            for payload_tpl, engine in SLEEP_PROBES:
                payload = payload_tpl.format(n=SLEEP_SECONDS)
                probe_url = self._with_param(
                    endpoint.url, param, f"{breaker} OR {payload}--"
                )
                probe = self.fetch(probe_url, raise_for_status=False)
                if probe is None or probe.elapsed < control_elapsed + threshold:
                    continue
                # Confirmation: the identical URL must be slow again.
                probe2 = self.fetch(probe_url, raise_for_status=False)
                if probe2 is None or probe2.elapsed < control_elapsed + threshold:
                    continue
                return self._finding(
                    endpoint,
                    param=param,
                    confidence=0.8,
                    evidence=(
                        f"`{breaker} OR {payload}--` took {probe2.elapsed:.2f}s "
                        f"(control {control_elapsed:.2f}s, threshold "
                        f"{threshold:.2f}s) on two consecutive requests."
                    ),
                    description=(
                        f"Parameter '{param}' delayed the response by "
                        f"{probe2.elapsed - control_elapsed:.2f}s when injected "
                        f"with `{payload}` (engine: {engine}) — time-based "
                        f"blind SQL injection."
                    ),
                    raw={"probe": "TIME_BASED", "engine": engine,
                         "payload": f"{breaker} OR {payload}--",
                         "elapsed": probe2.elapsed,
                         "control_elapsed": control_elapsed,
                         "threshold": threshold, "sleep_seconds": SLEEP_SECONDS},
                )
        return None

    # ------------------------------------------------------------------
    @staticmethod
    def _sql_error_in(body: str) -> str:
        low = body.lower()
        for sig in SQL_ERROR_SIGNATURES:
            if sig in low:
                return sig
        return ""

    @staticmethod
    def _query_params(url: str) -> list[str]:
        return list(parse_qs(urlparse(url).query).keys())

    @staticmethod
    def _with_param(url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        q = parse_qs(parts.query, keep_blank_values=True)
        q[param] = [value]
        return urlunparse(
            (parts.scheme, parts.netloc, parts.path, parts.params,
             urlencode(q, doseq=True), parts.fragment)
        )

    @staticmethod
    def _evidence_snippet(body: str, signature: str, radius: int = 160) -> str:
        low = body.lower()
        idx = low.find(signature)
        if idx < 0:
            return ""
        start = max(0, idx - radius)
        return body[start:idx + len(signature) + radius].replace("\n", " ")[:400]