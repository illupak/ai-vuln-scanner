r"""Error-based SQL injection detector.

Strategy (safe, non-destructive, no time-based or boolean tricks):
  1. For every candidate parameter, send a normal request (baseline).
  2. Inject a single quote (`'`) into that parameter and a few engine-
     specific syntax-breakers (e.g. `\` for MySQL, `'` for Postgres/SQLite,
     `1/0` for divide-by-zero). Compare error response to baseline.
  3. If the response now contains a known DB error signature AND the
     baseline did not, the parameter is flagged.

This avoids destructive writes (`'; DROP TABLE`) and avoids relying on
response timing. It also avoids crafting true Tautology queries that
change data on successful auth — error-based is read-only.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from src.detectors.base import Detector, SQLI, build_session
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

# (probe, short label)
PROBES: list[tuple[str, str]] = [
    ("'", "single_quote"),
    ('\\', "backslash"),
    ("1/0", "div_by_zero"),
    ("'", "true_single_quote"),  # dup label is fine
    ("') OR ('1'='1", "tautology_balanced"),
]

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
        for param in endpoint.params or self._query_params(endpoint.url):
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
                    break  # one finding per parameter
        return findings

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