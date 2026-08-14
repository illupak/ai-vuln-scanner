"""Reflected XSS detector.

Strategy (safe, non-destructive):
  1. For every GET parameter of an endpoint, submit an initial harmless
     probe (a random sentinel token). If the sentinel is reflected in the
     response body, the parameter is a candidate for reflection.
  2. For candidates, inject a small set of XSS payloads in HTML/attribute/
     script contexts and check for *unencoded* reflection of the payload's
     distinctive marker (e.g. `<img src=x onerror=...>`).
  3. Report one finding per confirmed parameter with the strongest evidence.

No payloads are executed client-side; detection is purely based on response
content, so scans are safe against the target and any third party.
"""
from __future__ import annotations

import random
import string
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from src.detectors.base import Detector, XSS
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

# marker -> payload. The marker is a unique token that must appear VERBATIM
# (unencoded) in the response for the payload to be considered reflected.
PAYLOADS: dict[str, str] = {
    "xss_img": '<img src=x onerror="alert(1)">',
    "xss_script": "<script>alert(1)</script>",
    "xss_svg": '<svg/onload=alert(1)>',
}


@register
class XssDetector(Detector):
    name = "Reflected Cross-Site Scripting (XSS)"
    category = XSS

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        params = self._candidate_params(endpoint)
        findings: list[Finding] = []
        for param in params:
            for marker, payload in PAYLOADS.items():
                url = self._with_param(endpoint.url, param, payload)
                resp = self.fetch(url)
                if resp is None or not resp.ok:
                    continue
                if self._is_reflected(payload, resp.text):
                    findings.append(
                        self._finding(
                            endpoint,
                            param=param,
                            confidence=0.9 if marker == "xss_img" else 0.8,
                            evidence=self._evidence_snippet(resp.text, payload),
                            description=(
                                f"User-supplied value of parameter '{param}' is "
                                "reflected into the response without HTML "
                                "encoding, allowing script injection."
                            ),
                            raw={"payload": payload, "marker": marker},
                        )
                    )
                    break  # one finding per parameter is enough
        return findings

    # ------------------------------------------------------------------
    def _candidate_params(self, endpoint: Endpoint) -> list[str]:
        """Parameters whose value is reflected at all (probe with a token)."""
        out: list[str] = []
        params = endpoint.params or self._query_params(endpoint.url)
        
        # If no params found, but looks like an API, try common parameters
        if not params and ("/api/" in endpoint.url.lower() or "/rest/" in endpoint.url.lower()):
            params = ["id", "q", "query", "email", "search"]

        for param in params:
            token = self._token()
            url = self._with_param(endpoint.url, param, token)
            resp = self.fetch(url)
            if resp is None or not resp.ok:
                continue
            if token in resp.text:
                out.append(param)
        return out

    @staticmethod
    def _query_params(url: str) -> list[str]:
        return list(parse_qs(urlparse(url).query).keys())

    @staticmethod
    def _token(length: int = 10) -> str:
        return "xss" + "".join(
            random.SystemRandom().choice(string.ascii_lowercase) for _ in range(length)
        )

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
    def _is_reflected(payload: str, body: str) -> bool:
        """True if the payload appears unencoded (verbatim) in the body."""
        return payload in body

    @staticmethod
    def _evidence_snippet(body: str, payload: str, radius: int = 120) -> str:
        idx = body.find(payload)
        if idx < 0:
            return ""
        start = max(0, idx - radius)
        return body[start:idx + len(payload) + radius].replace("\n", " ")[:400]