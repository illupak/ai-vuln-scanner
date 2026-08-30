"""NoSQL Injection (OWASP A03) detector.

Lesson from the S19 manual comparison (finding V-07): the manual pentest
found NoSQL injection on ``POST /rest/track-order`` — sending a JSON body
with a ``$where`` clause dumped every order in the database, including the
admin's email, with no authentication. The tool missed it because its SQLi
detector only fuzzed GET query params with SQL payloads.

Strategy (differential, safe):
  1. Baseline: POST a *known-bad* value to the endpoint (e.g. an
     id that cannot exist). The app should answer 4xx/empty.
  2. Inject: POST the same field wrapped in a MongoDB operator
     (``{"$ne": -1}`` / ``{"$where": "1==1"}``).
  3. If the injected request returns 2xx with real data (a JSON
     array/object with more content than the baseline), the endpoint is
     building a NoSQL query from unvalidated user input.

Only POST endpoints with JSON-ish bodies are probed, and only paths that
look like lookup/query endpoints (order, track, search, find, get, lookup).
No data is modified — we only ever send read-shaped payloads.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from src.detectors.base import Detector, NOSQLI
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Paths that look like lookup/query endpoints — where a NoSQLi probe is
# read-shaped and safe. Avoids POSTing $ne payloads to write endpoints.
_LOOKUP_PATH_RE = re.compile(
    r"(order|track|search|find|lookup|get|status|check|verify|list)",
    re.IGNORECASE,
)

# MongoDB operator payloads. $ne=-1 matches every document whose field is
# not -1 (i.e. all of them); $where 1==1 is always true.
_OPERATOR_PAYLOADS = (
    {"$ne": -1},
    {"$where": "1==1"},
)

# Fields commonly used as the injection point in lookup endpoints.
_CANDIDATE_FIELDS = ("id", "orderId", "trackId", "key", "ref", "code")


def _looks_like_json_body(text: str) -> bool:
    text = (text or "").strip()
    return text.startswith(("{", "[")) or "application/json" in text


def _count_data(text: str) -> int:
    """Rough 'amount of data' heuristic: JSON tokens + length."""
    text = (text or "").strip()
    if not text:
        return 0
    # A JSON array with N elements is more data than an empty object.
    if text.startswith("["):
        return len(text) + text.count(",")
    if text.startswith("{"):
        return len(text)
    return len(text)


@register
class NoSqlInjectionDetector(Detector):
    name = "NoSQL Injection"
    category = NOSQLI

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        method = (endpoint.method or "GET").upper()
        path = (urlparse(endpoint.url).path or "")
        if not _LOOKUP_PATH_RE.search(path):
            return []
        if method in ("POST", "PUT"):
            return self._scan_json_body(endpoint, path)
        if method == "GET":
            return self._scan_path_param(endpoint, path)
        return []

    def _scan_json_body(self, endpoint: Endpoint,
                        path: str) -> list[Finding]:
        """POST-body NoSQLi: wrap a field in $ne / $where and compare."""
        # Baseline: a field value that cannot exist.
        baseline_hit = False
        baseline_data = 0
        for field in _CANDIDATE_FIELDS:
            baseline = self.post(endpoint.url, json_body={field: "__no_such_value__"},
                                 raise_for_status=False)
            if baseline is None:
                return []
            if baseline.status_code in (200, 201):
                baseline_data = _count_data(baseline.text or "")
                baseline_hit = True
            break  # one field is enough for the differential
        if not baseline_hit:
            # Endpoint answers 4xx to a bad value — perfect: injection
            # making it answer 2xx is a clean signal.
            pass
        for op in _OPERATOR_PAYLOADS:
            for field in _CANDIDATE_FIELDS:
                resp = self.post(endpoint.url, json_body={field: op},
                                 raise_for_status=False)
                if resp is None:
                    continue
                if resp.status_code in (200, 201):
                    text = (resp.text or "").strip()
                    data = _count_data(text)
                    # Signal: injected request succeeded AND returned at
                    # least as much data as the baseline (usually much
                    # more, since $ne matches every document).
                    if data > 0 and (not baseline_hit or data > baseline_data):
                        return [self._finding(
                            endpoint,
                            method="POST",
                            confidence=0.8,
                            description=(
                                f"NoSQL injection on '{field}' at "
                                f"{path}: wrapping the value in a MongoDB "
                                f"operator ({json.dumps(op)}) changed the "
                                "query result — the endpoint concatenates "
                                "user input into a NoSQL query. An "
                                "attacker can dump every record or bypass "
                                "authentication with no credentials."
                            ),
                            evidence=(
                                f"payload={field}:{json.dumps(op)} "
                                f"status={resp.status_code} "
                                f"body_bytes={len(text)} "
                                f"baseline_bytes={baseline_data} "
                                f"body={text[:140]!r}"
                            ),
                            remediation=(
                                "Never accept raw operators in query "
                                "parameters: reject keys starting with "
                                "'$', allow-list the fields you read, and "
                                "use typed parameter binding (e.g. Mongoose "
                                "sanitizers) instead of passing the body "
                                "straight to find()."
                            ),
                        )]
        return []

    def _scan_path_param(self, endpoint: Endpoint,
                         path: str) -> list[Finding]:
        """Path-param NoSQLi (manual V-07 on Juice Shop).

        ``/rest/track-order/:id`` builds ``find({$where:
        "this.orderId === '<id>'"})`` straight from the URL segment — the
        classic Juice Shop NoSQLi. Injecting ``1' || '1'=='1`` makes the
        where-clause always true and dumps every order. Probe: swap the
        final path segment for an always-true expression and compare the
        data volume against the baseline response.
        """
        url = endpoint.url
        q = urlparse(url)
        segs = [s for s in q.path.split("/") if s]
        if not segs:
            return []
        payload = "1' || '1'=='1"
        import urllib.parse as _up
        new_segs = segs[:-1] + [_up.quote(payload, safe="")]
        new_path = "/" + "/".join(new_segs)
        if q.query:
            injected = f"{q.scheme}://{q.netloc}{new_path}?{q.query}"
        else:
            injected = f"{q.scheme}://{q.netloc}{new_path}"

        baseline = self.fetch(url, raise_for_status=False)
        if baseline is None or baseline.status_code not in (200, 201):
            return []
        baseline_text = (baseline.text or "").strip()
        baseline_data = _count_data(baseline_text)
        # Baseline must be a JSON result with at most one record; otherwise
        # the endpoint is not a lookup (or already returns everything).
        if baseline_data == 0 or baseline_text.startswith("["):
            return []

        resp = self.fetch(injected, raise_for_status=False)
        if resp is None or resp.status_code not in (200, 201):
            return []
        text = (resp.text or "").strip()
        data = _count_data(text)
        if data > baseline_data:
            return [self._finding(
                endpoint,
                confidence=0.8,
                description=(
                    f"NoSQL injection in path parameter at {path}: "
                    f"replacing the id segment with an always-true "
                    "expression returned more records than the baseline "
                    "— the route concatenates the URL segment into a "
                    "MongoDB $where clause. An attacker can dump every "
                    "record in the collection with no credentials."
                ),
                evidence=(
                    f"payload={payload!r} "
                    f"status={resp.status_code} "
                    f"body_bytes={len(text)} "
                    f"baseline_bytes={baseline_data} "
                    f"body={text[:140]!r}"
                ),
                remediation=(
                    "Do not build $where clauses from user input. Match "
                    "typed fields with bound parameters (e.g. "
                    "{orderId: req.params.id}) and validate the id "
                    "against a strict allow-list format."
                ),
            )]
        return []
