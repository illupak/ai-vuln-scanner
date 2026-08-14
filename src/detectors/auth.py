"""Identification and Authentication Failures (OWASP A07) detector.

Passive checks — no payloads:
  1. Cookies set without HttpOnly (session token readable by JS -> XSS
     can steal it).
  2. Cookies set without SameSite (CSRF surface enlarged).

Safe on every endpoint.
"""
from __future__ import annotations

import re

from src.detectors.base import Detector, AUTH
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

_SET_COOKIE_RE = re.compile(r"set-cookie", re.IGNORECASE)


@register
class AuthDetector(Detector):
    name = "Identification and Authentication Failures"
    category = AUTH

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self.fetch(endpoint.url, raise_for_status=False)
        if resp is None:
            return []
        cookies = [
            v for k, v in (resp.headers or {}).items()
            if _SET_COOKIE_RE.match(k)
        ]
        issues: list[dict] = []
        for cookie_header in cookies:
            cookie_name = cookie_header.split("=", 1)[0].strip()
            low = cookie_header.lower()
            flags_missing = []
            if "httponly" not in low:
                flags_missing.append("HttpOnly")
            if "samesite" not in low:
                flags_missing.append("SameSite")
            if flags_missing:
                issues.append({"cookie": cookie_name,
                               "flags_missing": flags_missing})
        if not issues:
            return []
        return [self._finding(
            endpoint,
            confidence=0.7,
            evidence="; ".join(
                f"Set-Cookie: {c['cookie']} missing {', '.join(c['flags_missing'])}"
                for c in issues
            ),
            description=(
                "Session/state cookies are set without hardening flags: "
                + "; ".join(
                    f"{c['cookie']} lacks {' and '.join(c['flags_missing'])}"
                    for c in issues
                )
                + ". HttpOnly keeps tokens out of document.cookie (XSS "
                  "exfiltration); SameSite shrinks the CSRF surface."
            ),
            remediation=(
                "Set HttpOnly and SameSite=Lax (or Strict) on all cookies; "
                "only JS-required cookies may omit HttpOnly."
            ),
            raw={"cookie_issues": issues},
        )]
