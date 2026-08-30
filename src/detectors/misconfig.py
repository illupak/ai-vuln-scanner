"""Security Misconfiguration (OWASP A05) detector.

Passive header inspection — no payloads, no state change:
  1. Fetch the endpoint (GET, follow the response).
  2. Check for a set of well-known security headers and flag the missing
     ones (HSTS only when served over HTTPS, where it applies).

Safe on every endpoint; emits Low/Info-severity findings that the severity
scorer converts via CATEGORY_BASE["misconfig"].
"""
from __future__ import annotations

from urllib.parse import urlparse

from src.detectors.base import Detector, MISCONFIG
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

# (header, human name, why it matters)
SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("content-security-policy",
     "Content-Security-Policy",
     "limits script/style sources, mitigating XSS and data injection"),
    ("x-frame-options",
     "X-Frame-Options",
     "prevents clickjacking via framing"),
    ("x-content-type-options",
     "X-Content-Type-Options",
     "prevents MIME-sniffing of responses"),
    ("referrer-policy",
     "Referrer-Policy",
     "controls how much referrer info leaks to other origins"),
)
# HSTS only has meaning over HTTPS.
HSTS = "strict-transport-security"


@register
class MisconfigDetector(Detector):
    name = "Security Misconfiguration"
    category = MISCONFIG

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self.fetch(endpoint.url, raise_for_status=False)
        if resp is None:
            return []
        headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
        scheme = urlparse(endpoint.url).scheme.lower()
        missing: list[str] = []
        reasons: list[str] = []
        for hname, human, why in SECURITY_HEADERS:
            if hname not in headers:
                missing.append(human)
                reasons.append(f"{human}: {why}")
        if scheme == "https" and HSTS not in headers:
            missing.append("Strict-Transport-Security")
            reasons.append(
                "Strict-Transport-Security: prevents HTTP downgrade"
            )
        findings: list[Finding] = []
        if missing:
            findings.append(self._finding(
                endpoint,
                confidence=0.7,
                evidence=(
                    f"Missing headers: {', '.join(missing)} | "
                    f"Response headers: {self._header_summary(headers)}"
                ),
                description=(
                    "The endpoint omits one or more standard security headers: "
                    + "; ".join(reasons) + "."
                ),
                remediation=(
                    "Configure the server to send the missing headers on every "
                    "response (CSP restrictive first, then loosen as needed)."
                ),
                raw={
                    "missing_headers": missing,
                    "scope": "server",
                    "sig": "missing-security-headers:" + ",".join(sorted(missing)),
                },
            ))
        cors = self._check_cors(endpoint)
        if cors:
            findings.append(self._finding(
                endpoint,
                confidence=0.8,
                evidence=cors[1],
                description=cors[0],
                remediation=(
                    "Restrict CORS to an explicit allowlist of trusted origins; "
                    "never combine Access-Control-Allow-Origin: * with "
                    "Allow-Credentials."
                ),
                raw={"scope": "server", "sig": "cors-wildcard"},
            ))
        return findings

    def _check_cors(self, endpoint: Endpoint) -> tuple[str, str] | None:
        """Issue a request with a hostile Origin and see what CORS allows."""
        try:
            resp = self.fetch(endpoint.url,
                        raise_for_status=False, allow_redirects=False,
                        headers={"Origin": "https://evil.example.invalid"})
        except Exception:
            return None
        if resp is None:
            return None
        aco = resp.headers.get("Access-Control-Allow-Origin", "") or \
              resp.headers.get("access-control-allow-origin", "")
        if aco == "*":
            if resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true":
                return ("CORS allows wildcard origin with credentials "
                        "(ACAO=* + ACAC=true): any site can read responses "
                        "and act on the user's session.", "ACAO=* ACAC=true")
            return ("CORS allows wildcard origin '*' (no allowlist): any "
                    "site can read this resource's responses.", "ACAO=*")
        if aco == "https://evil.example.invalid":
            return ("CORS reflects arbitrary Origin header: any site can "
                    "read this resource's responses.", f"ACAO={aco[:40]}")
        return None

    @staticmethod
    def _header_summary(headers: dict[str, str], limit: int = 8) -> str:
        items = sorted(headers.items())[:limit]
        return ", ".join(f"{k}={v}" for k, v in items)
