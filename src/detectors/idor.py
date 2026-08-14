"""Insecure Direct Object Reference (IDOR) detector.

Strategy (passive, non-destructive):
  1. Probe the endpoint with a baseline identifier (1).
  2. Probe with a different identifier (2). If the response looks like a
     successful resource retrieval (status 200, body length comparable to
     baseline, no auth challenge), then the resource is reachable by any
     caller without authorization — classic IDOR.

This detector is *config-driven* and *pattern-driven*: it scans URLs whose
query parameters match a configurable name pattern (`id`, `uid`, `user_id`,
etc.). For a real pentest, the operator must supply a list of test
identifiers (auth0's session user_id, a low-privilege user_id, etc.).

The detector never modifies state — it only GETs.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from src.detectors.base import Detector, IDOR
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

DEFAULT_ID_PATTERNS: tuple[str, ...] = (
    r"^id$",
    r"^.*_id$",
    r"^uid$",
    r"^user(id)?$",
    r"^order(id)?$",
    r"^doc(id)?$",
    r"^file(id)?$",
    r"^email(id)?$",
    r"^user$",
    r"^mail$",
)
DEFAULT_TEST_IDS: tuple[str, ...] = ("1", "2", "100", "9999")


@register
class IdorDetector(Detector):
    name = "Insecure Direct Object Reference (IDOR)"
    category = IDOR

    # Operators can override at instance level (e.g. from a scan profile).
    id_patterns: tuple[str, ...] = DEFAULT_ID_PATTERNS
    test_ids: tuple[str, ...] = DEFAULT_TEST_IDS

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        params = endpoint.params or self._query_params(endpoint.url)

        # If no params found, but looks like an API, try common parameters
        if not params and ("/api/" in endpoint.url.lower() or "/rest/" in endpoint.url.lower()):
            params = ["id", "uid", "user", "email"]

        for param in params:
            if not self._is_id_like(param):
                continue
            baseline = self.fetch(endpoint.url, raise_for_status=False)
            if baseline is None or baseline.status_code != 200:
                continue
            # Differential IDOR probe: fetch the same param with two very
            # different values. If the app ignores the parameter (a common
            # REST pattern for unknown params), both responses are
            # identical — that is NOT an IDOR, it is just a
            # param-tolerant route. If the responses diverge, the app
            # actually used the id in a lookup; a resource-like answer to
            # a low id without any auth challenge is the IDOR signal.
            low_url = self._with_param(endpoint.url, param, self.test_ids[0])
            high_url = self._with_param(endpoint.url, param, self.test_ids[-1])
            low_resp = self.fetch(low_url, raise_for_status=False)
            high_resp = self.fetch(high_url, raise_for_status=False)
            if low_resp is None or high_resp is None:
                continue
            # Stability check: dynamic endpoints (captchas, CSRF tokens,
            # timestamps, random ads) return a different body for the SAME
            # request — any id-driven "difference" is then meaningless.
            low_repeat = self.fetch(low_url, raise_for_status=False)
            if low_repeat is None or low_repeat.text != low_resp.text:
                continue
            if not (
                self._looks_like_resource(low_resp, baseline)
                and self._looks_like_resource(high_resp, baseline)
            ):
                continue
            if low_resp.text == high_resp.text:
                # Identical bodies -> parameter value had no effect.
                continue
            findings.append(
                self._finding(
                    endpoint,
                    param=param,
                    confidence=0.7,
                    evidence=self._evidence(low_resp),
                    description=(
                        f"Object lookup on '{param}' returns resource-like "
                        f"responses for both `{self.test_ids[0]}` and "
                        f"`{self.test_ids[-1]}` with DIFFERENT bodies "
                        f"(status={low_resp.status_code}, "
                        f"len={len(low_resp.text)} vs {len(high_resp.text)}), "
                        "indicating the id is used to fetch an object "
                        "without an authorization check."
                    ),
                    raw={"low_id": self.test_ids[0], "high_id": self.test_ids[-1],
                         "status": low_resp.status_code,
                         "low_length": len(low_resp.text),
                         "high_length": len(high_resp.text),
                         "baseline_length": len(baseline.text)},
                )
            )
        return findings

    # ------------------------------------------------------------------
    @staticmethod
    def _is_id_like(param: str) -> bool:
        return any(re.match(p, param, re.IGNORECASE) for p in IdorDetector.id_patterns)

    @staticmethod
    def _looks_like_resource(resp, baseline) -> bool:
        if resp.status_code != 200:
            return False
        # Body length within ±50% of baseline — heuristic, not strict.
        if baseline.text:
            ratio = len(resp.text) / max(1, len(baseline.text))
            if not 0.5 <= ratio <= 2.0:
                return False
        # Common auth-challenge signals (would mean the request was blocked).
        low = resp.text.lower()
        if any(sig in low for sig in (
            "unauthorized", "forbidden", "login required",
            "access denied", "403 forbidden", "404 not found",
        )):
            return False
        # Router/SPA catch-all error pages (e.g. "Unexpected path",
        # "Cannot GET", "No route") are not resources — they reflect the
        # URL back at us and would otherwise be indistinguishable from
        # a real object. Requiring a non-error, non-echo body keeps the
        # detector FP-averse.
        if any(sig in low for sig in (
            "unexpected path", "cannot get", "cannot post",
            "no route", "not found", "error:",
        )):
            return False
        return True

    @staticmethod
    def _evidence(resp, radius: int = 200) -> str:
        body = resp.text
        return body[:radius].replace("\n", " ")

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