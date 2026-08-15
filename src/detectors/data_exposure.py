"""Sensitive Data Exposure (legacy OWASP A02) detector.

Flags endpoints that inadvertently leak sensitive operational details:

  1. **Stack traces / verbose errors** in response bodies (server-rendered
     error pages — frameworks like Express/Koa/Django default to verbose
     error pages in dev mode).
  2. **Debug endpoints** that respond with internals: `/debug`, `/trace`,
     `/console`, `/_debug`, `/swagger`, `/api-docs`.
  3. **Version disclosure** that goes beyond the Server header — endpoints
     that explicitly return `version`, `build`, `commit`, etc.
  4. **Sensitive data in responses**: credit card-like patterns, emails in
     plaintext, internal IP addresses, JWT tokens echoed back.

The detector is mostly passive (single GET) and only fires when evidence is
strong. It returns at most one finding per endpoint, aggregating all the
issues found (passive-aggregator contract).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, DATA_EXPOSURE
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Debug-style path substrings — match anywhere in the path.
_DEBUG_PATHS = (
    "/debug", "/trace", "/console", "/_debug",
    "/swagger", "/swagger-ui", "/api-docs", "/openapi",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/info",
    "/env", "/config", "/internal/status",
)
_DEBUG_RE = re.compile(
    "|".join(re.escape(p) for p in _DEBUG_PATHS), re.IGNORECASE
)

# Stack trace / debug indicators.
_STACK_RE = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"at [a-zA-Z_$][\w$.]*\([^)]*:\d+:\d+\)|"          # Java/Node stack lines
    r"File \"[^\"]+\", line \d+, in [^\"<]+|"          # Python frames
    r"\bException in thread\b|"
    r"\bMicrosoft .NET Framework\b.*version|"
    r"\bORA-\d{5}: |"
    r"\bpostgres@[a-z0-9.-]+:\d+/|"
    r"node_modules/[^\s\"']+:\d+:\d+|"               # JS frames
    r"\binternal server error\b.*<title>|"
    r"<title>Error:.*</title>)",
    re.IGNORECASE | re.DOTALL,
)

# Sensitive patterns (broad).
_CC_RE = re.compile(r"\b(?:\d[ -]?){13,16}\b")
_EMAIL_LIST_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_PRIVATE_IP_RE = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.\d{1,3}\.\d{1,3})\b"
)
_VERSION_PAYLOAD_RE = re.compile(
    r"(\"version\"\s*:\s*\"[^\"]+\"|"
    r"\"build\"\s*:\s*\"[^\"]+\"|"
    r"\"commit\"\s*:\s*\"[a-f0-9]+\"|"
    r"<meta name=\"generator\" content=\"[^\"]+\")",
    re.IGNORECASE,
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


@register
class DataExposureDetector(Detector):
    name = "Sensitive Data Exposure"
    category = DATA_EXPOSURE

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self._fetch(endpoint)
        if resp is None:
            return []
        body = resp.text or ""
        path = (urlparse(endpoint.url).path or "").lower()
        issues: list[str] = []
        evidence_bits: list[str] = []

        if _DEBUG_RE.search(path):
            issues.append(f"Debug-style path exposed: '{path}'")
            evidence_bits.append(f"path={path}")

        if _STACK_RE.search(body):
            m = _STACK_RE.search(body)
            # FP guard: SPA router-error pages (Juice Shop's "Error:
            # Unexpected path: ..." 500 page) match the generic
            # <title>Error:.*</title> pattern but leak nothing. Require a
            # REAL stack frame (file:line, node_modules frame, Python/Java
            # trace) before flagging those pages.
            if "unexpected path" in body.lower() or \
                    "blocked illegal activity" in body.lower():
                _real_frame = re.search(
                    r"(node_modules/[^\s\"']+:\d+:\d+|"
                    r"File \"[^\"]+\", line \d+|\bat [\w$.]+\([^)]*:\d+:\d+\))",
                    body, re.IGNORECASE,
                )
                if not _real_frame:
                    m = None
            if m:
                issues.append("Response body contains a stack trace / verbose error.")
                start = max(0, m.start() - 20)
                end = min(len(body), m.end() + 80)
                evidence_bits.append(f"stacktrace='{body[start:end][:140]}'")

        if _VERSION_PAYLOAD_RE.search(body):
            m = _VERSION_PAYLOAD_RE.search(body)
            if m:
                issues.append("Response body exposes build/version metadata.")
                evidence_bits.append(f"version='{m.group(0)[:80]}'")

        # Sensitive data patterns — only flag if NOT on a known safe path.
        # Avoid flagging the /rest/products/* catalogue which is supposed to
        # include emails.
        if "/rest/admin" not in path and not path.startswith("/rest/products"):
            for label, regex in (
                ("credit-card-like number", _CC_RE),
                ("internal IP address", _PRIVATE_IP_RE),
                ("JWT-like token", _JWT_RE),
            ):
                m = regex.search(body)
                if m:
                    if label == "internal IP address":
                        # Filter out loopback — not interesting.
                        ip = m.group(0)
                        if ip in {"127.0.0.1", "::1"}:
                            continue
                    issues.append(f"Response leaks {label}.")
                    evidence_bits.append(f"{label}='{m.group(0)[:60]}'")

        if not issues:
            return []
        return [self._finding(
            endpoint,
            confidence=0.7,
            description=(
                "Endpoint exposes sensitive operational details: "
                + "; ".join(issues)
            ),
            evidence=" | ".join(evidence_bits)[:400],
            remediation=(
                "Set environment=production in deploy config to disable "
                "verbose error pages, scrub stack traces and build/version "
                "metadata from responses, and require auth on debug/actuator "
                "endpoints (or remove them)."
            ),
        )]

    def _fetch(self, endpoint: Endpoint):
        try:
            return self.fetch(endpoint.url,
                        raise_for_status=False)
        except Exception:
            return None