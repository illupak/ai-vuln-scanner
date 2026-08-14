"""Cryptographic Failures (OWASP A02) detector.

Passive checks — no payloads:
  1. Cleartext transport: flag HTTP-only targets, EXCEPT loopback/lab hosts
     (127.0.0.1, localhost, ::1) where plain HTTP is the norm in dev.
  2. Session cookies set without the Secure flag over HTTPS.

Safe on every endpoint.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, CRYPTO
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}

_SET_COOKIE_RE = re.compile(r"set-cookie", re.IGNORECASE)


@register
class CryptoDetector(Detector):
    name = "Cryptographic Failures"
    category = CRYPTO

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        parts = urlparse(endpoint.url)
        scheme = (parts.scheme or "http").lower()
        host = (parts.hostname or "").lower().strip("[]")
        findings: list[Finding] = []

        if scheme != "https" and host not in _LOOPBACK_HOSTS:
            findings.append(self._finding(
                endpoint,
                confidence=0.8,
                evidence=f"Scheme: {scheme}://{parts.netloc}",
                description=(
                    "Target is served over cleartext HTTP. Traffic — "
                    "including any credentials or session tokens — is "
                    "visible to network observers and trivially "
                    "modifiable in transit."
                ),
                remediation=(
                    "Enforce HTTPS end-to-end: TLS termination, "
                    "HTTP->HTTPS redirect, and HSTS."
                ),
                raw={"scheme": scheme},
            ))

        resp = self.fetch(endpoint.url, raise_for_status=False)
        if resp is None:
            return findings
        cookies = [
            v for k, v in (resp.headers or {}).items()
            if _SET_COOKIE_RE.match(k)
        ]
        insecure: list[str] = []
        for cookie_header in cookies:
            cookie_name = cookie_header.split("=", 1)[0].strip()
            if scheme == "https" and "secure" not in cookie_header.lower():
                insecure.append(cookie_name)
        if insecure:
            findings.append(self._finding(
                endpoint,
                confidence=0.7,
                evidence="; ".join(
                    f"Set-Cookie: {c} missing Secure" for c in insecure
                ),
                description=(
                    f"Cookie(s) {', '.join(insecure)} are set without the "
                    "Secure flag over HTTPS: they can be transmitted over "
                    "plain HTTP and intercepted."
                ),
                remediation=(
                    "Set the Secure flag on every cookie so it is only "
                    "sent over HTTPS."
                ),
                raw={"cookies_without_secure": insecure},
            ))
        return findings
