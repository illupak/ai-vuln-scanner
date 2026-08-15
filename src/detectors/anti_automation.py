"""Broken Anti-Automation (OWASP API4 / WSTG-ATHN-03) detector.

Catches endpoints that accept authentication or sensitive POST traffic without
throttling. Probes with a small burst of identical requests against login /
register endpoints and looks for two signals:

  1. **No throttling at all** — every response is identical and comes back
     within budget. Real rate-limiters return 429 or stretch the response
     time after N requests.
  2. **Account-existence oracle** — register/login endpoint reports
     "email already exists" / "user not found" with different bodies for
     unknown vs. known emails. Attackers can enumerate accounts.

The detector is rate-limit friendly itself: small burst (5 requests), and
only runs against auth-shaped endpoints identified by path regex.
"""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

from src.detectors.base import Detector, ANTIAUTOMATION
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


_BURST_SIZE = 5
_BUDGET_SEC = 6.0

# Endpoints that MUST throttle (POST/PUT) — path-based matcher.
_AUTH_PATH_RE = re.compile(
    r"(/rest/user/login|/rest/user/register|/api/users/login|"
    r"/api/users/register|/api/v1/(login|register)|"
    r"/api/v2/users|/rest/admin/login|"
    r"/rest/user/change-password|/rest/user/reset-password)",
    re.IGNORECASE,
)
_LOGIN_PATH_RE = re.compile(
    r"(/rest/user/login|/api/users/login|"
    r"/api/v1/(login|register)|/rest/admin/login)",
    re.IGNORECASE,
)


@register
class AntiAutomationDetector(Detector):
    name = "Broken Anti-Automation"
    category = ANTIAUTOMATION

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        path = (urlparse(endpoint.url).path or "")
        is_login = bool(_LOGIN_PATH_RE.search(path))
        is_auth_target = bool(_AUTH_PATH_RE.search(path))
        if not is_auth_target:
            return []
        findings = self._check_burst(endpoint)
        if is_login:
            oracle = self._check_account_existence_oracle(endpoint)
            if oracle:
                findings.append(oracle)
        return findings

    def _post(self, endpoint: Endpoint, body: dict):
        try:
            return self.post(endpoint.url, json_body=body,
                             raise_for_status=False)
        except Exception:
            return None

    def _check_burst(self, endpoint: Endpoint) -> list[Finding]:
        bodies: list[str] = []
        statuses: list[int] = []
        started = time.monotonic()
        method = (endpoint.method or "POST").upper()
        for _ in range(_BURST_SIZE):
            resp = self._post(endpoint, {"email": "anti-automation-probe@"
                                                  "example.invalid",
                                         "password": "wrong"})
            if resp is None:
                return []
            bodies.append((resp.text or "")[:200])
            statuses.append(resp.status_code)
        elapsed = time.monotonic() - started
        if any(s == 429 for s in statuses):
            return []
        if any(re.search(r"(locked|too many|rate[-_ ]?limit|slow down|try later)",
                         b, re.IGNORECASE) for b in bodies):
            return []
        if elapsed < _BUDGET_SEC and statuses and all(s < 500 for s in statuses):
            return [self._finding(
                endpoint,
                method=method,
                confidence=0.65,
                description=(
                    f"No throttling detected: {_BURST_SIZE} identical "
                    f"{method} requests to {path_segment(endpoint)} "
                    f"completed in {elapsed:.2f}s with no 429 / lockout. "
                    f"Brute force / credential-stuffing is not gated."
                ),
                evidence=(f"statuses={statuses} elapsed={elapsed:.2f}s "
                          f"sample_body={bodies[0][:120]!r}"),
                remediation=(
                    "Add per-IP and per-account throttling (token bucket / "
                    "sliding window) and a captcha gate after N failed "
                    "attempts in a window."
                ),
            )]
        return []

    def _check_account_existence_oracle(self, endpoint: Endpoint) -> Finding | None:
        resp_a = self._post(endpoint, {"email": "definitely-not-registered-"
                                              "user@example.invalid",
                                        "password": "wrong"})
        resp_b = self._post(endpoint, {"email": "admin@juice-sh.op",
                                        "password": "wrong"})
        if not (resp_a and resp_b):
            return None
        a = (resp_a.text or "").strip()
        b = (resp_b.text or "").strip()
        if not a or not b or a == b:
            return None
        if not (re.search(r"invalid|incorrect|wrong|unknown", a, re.IGNORECASE) and
                re.search(r"invalid|incorrect|wrong|unknown", b, re.IGNORECASE)):
            return None
        return self._finding(
            endpoint,
            method=(endpoint.method or "POST").upper(),
            confidence=0.7,
            description=(
                "Login endpoint leaks account existence: response for an "
                "unknown email differs from the response for a known email "
                "with the same wrong password. Attackers can enumerate "
                "registered accounts."
            ),
            evidence=f"unknown={a[:80]!r} known={b[:80]!r}",
            remediation=(
                "Return a single identical error message for unknown-email "
                "and wrong-password cases."
            ),
        )


def path_segment(endpoint: Endpoint) -> str:
    """Short human label of the endpoint's path for descriptions."""
    return urlparse(endpoint.url).path or "/"