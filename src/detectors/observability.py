"""Observability Failures (OWASP A09:2021) detector.

A purely-passive header + behavior check. Per endpoint, looks for:

  1. **No security-relevant headers** — CSP, X-Content-Type-Options,
     Referrer-Policy, Permissions-Policy are all missing.
  2. **Missing X-Request-Id / X-Correlation-Id** — the app has no way to
     correlate logs to a single user request, which is the textbook
     observability failure.
  3. **Cache-Control: public on sensitive paths** — authentication, admin,
     user-detail endpoints should be `no-store`, not cacheable.
  4. **Server banner leak** — `Server: nginx/1.18.0 (Ubuntu)` style headers.

The misconfig detector already covers some of this; this detector focuses on
the *operational observability* lens (logging, correlation, caching) so the
two are complementary rather than overlapping.
"""
from __future__ import annotations

import re as _re
from urllib.parse import urlparse

from src.detectors.base import Detector, OBSERVABILITY
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


_REQUIRED_HEADERS = (
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "Referrer-Policy",
)
_CORRELATION_HEADERS = (
    "X-Request-Id",
    "X-Correlation-Id",
    "Request-Id",
    "Traceparent",
)
_SENSITIVE_PATH_RE = (
    "login", "register", "admin", "user", "auth", "token",
    "session", "account", "password",
)


@register
class ObservabilityDetector(Detector):
    name = "Observability Failures"
    category = OBSERVABILITY

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self._fetch(endpoint)
        if resp is None:
            return []
        headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
        path = (urlparse(endpoint.url).path or "").lower()
        is_sensitive = any(seg in path for seg in _SENSITIVE_PATH_RE)

        missing_required = [h for h in _REQUIRED_HEADERS if h.lower() not in headers]
        missing_correlation = [h for h in _CORRELATION_HEADERS if h.lower() not in headers]
        cache_control = headers.get("cache-control", "")
        server = headers.get("server", "")
        xpb = headers.get("x-powered-by", "")

        # Don't fire if at least the required-headers check passes AND no
        # cache-control issue is present on a sensitive path.
        flags: list[str] = []
        evidence: list[str] = []
        if missing_required:
            flags.append(
                f"Missing security headers: {', '.join(missing_required)}"
            )
            evidence.append(f"missing={missing_required}")
        if missing_correlation and is_sensitive:
            flags.append(
                f"Sensitive path lacks request-correlation header "
                f"(none of {', '.join(_CORRELATION_HEADERS)} present)."
            )
            evidence.append("no-correlation")
        if is_sensitive and cache_control and "no-store" not in cache_control.lower() \
                and "private" not in cache_control.lower() and \
                "public" in cache_control.lower():
            flags.append(
                f"Sensitive path is publicly cacheable: Cache-Control={cache_control!r}"
            )
            evidence.append(f"cache={cache_control[:40]}")
        if server and _re.match(r"^\S+/\d", server):
            flags.append(f"Server banner exposes version: '{server}'.")
            evidence.append(f"server={server[:40]}")
        if xpb:
            flags.append(f"X-Powered-By header exposes framework: '{xpb}'.")
            evidence.append(f"xpb={xpb[:40]}")

        if not flags:
            return []
        return [self._finding(
            endpoint,
            confidence=0.6,
            description=(
                "Observability / hardening signals: " + "; ".join(flags)
            ),
            evidence=" | ".join(evidence)[:400],
            remediation=(
                "Add CSP / X-Content-Type-Options / Referrer-Policy, "
                "emit X-Request-Id for log correlation, set Cache-Control: "
                "no-store on auth/sensitive endpoints, and suppress Server / "
                "X-Powered-By banners in production."
            ),
            raw={
                "flags": flags,
                "scope": "server",
                "sig": "observability:" + "|".join(sorted(evidence)),
            },
        )]

    def _fetch(self, endpoint: Endpoint):
        try:
            return self.fetch(endpoint.url,
                        raise_for_status=False)
        except Exception:
            return None