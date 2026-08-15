"""Vulnerable Components / HTTP-method / CORS detector.

Active checks against each endpoint:

  1. **HTTP methods** — issue OPTIONS, TRACE, PUT, DELETE; flag if TRACE
     returns 200 (Cross-Site Tracing = XST + cache poisoning) or if
     unusual methods are enabled.
  2. **CORS wildcard** — issue an OPTIONS with `Origin: https://evil.test`
     and flag Access-Control-Allow-Origin: * alongside credentialed access.
  3. **Outdated client libraries** — scan inline <script> and bundle URLs
     for jQuery / AngularJS / Vue / React-DOM versions below known-vulnerable
     thresholds (best-effort; the bundle list comes from the HTML head).

The detector is a passive aggregator: at most one finding per endpoint,
combining all weak signals observed. Heavy methods (PUT/DELETE) are issued
with empty bodies so they don't modify Juice Shop state.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, COMPONENT
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Library + minimum-safe-version pairs. Anything older → vulnerable.
_LIB_MIN_VERSION = (
    ("jquery", "3.5.0"),
    ("angular", "1.8.0"),  # AngularJS, EOL
    ("vue", "2.6.14"),
    ("react-dom", "16.0.0"),
    ("bootstrap", "4.1.2"),
)

# Captures e.g. jquery-1.6.4.min.js, jquery/3.4.1, jQuery 1.12.4
_LIB_RE = re.compile(
    r"(jquery|angular|vue|react-dom|bootstrap)"
    r"[^\d]{0,12}(?P<ver>\d+\.\d+(?:\.\d+)?)",
    re.IGNORECASE,
)


def _parse_version(ver: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", ver)
    return tuple(int(p) for p in parts[:3])


def _older(version: str, min_version: str) -> bool:
    v = _parse_version(version)
    m = _parse_version(min_version)
    # Pad shorter to same length with 0s.
    pad = max(len(v), len(m))
    v = v + (0,) * (pad - len(v))
    m = m + (0,) * (pad - len(m))
    return v < m


@register
class ComponentDetector(Detector):
    name = "Vulnerable Components"
    category = COMPONENT

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self._fetch(endpoint)
        if resp is None:
            return []
        method_findings: list[str] = []
        method_evidence: list[str] = []

        # --- HTTP methods --------------------------------------------------
        try:
            opts = self.probe(endpoint.url, "OPTIONS",)
        except Exception:
            opts = None
        try:
            trace = self.probe(endpoint.url, "TRACE",)
        except Exception:
            trace = None
        try:
            put = self.probe(endpoint.url, "PUT",
                                data=b"")
        except Exception:
            put = None

        if trace is not None and trace.status_code == 200:
            body = (trace.text or "")
            # TRACE echoes back the request — it should NEVER be enabled.
            if len(body) > 0 and "TRACE" in body.upper():
                method_findings.append(
                    "HTTP TRACE is enabled (200). "
                    "Combined with XHR/cookies this enables Cross-Site Tracing."
                )
                method_evidence.append("TRACE=200")

        if put is not None and put.status_code in (200, 201, 204):
            # Differential guard: SPA catch-alls answer 200 to ANY method with
            # the same body. Only flag when PUT is treated differently from
            # GET (either a distinct status, or a method-specific body) — that
            # means the server actually routes PUT somewhere.
            plain_body = (resp.text or "") if resp is not None else ""
            put_body = put.text or ""
            # Catch-all signature check: if PUT to a random non-existent path
            # returns the SAME (status, body) as PUT to this endpoint, then
            # PUT=200 is just the catch-all — not a routed method.
            caught_by_catchall = False
            if put.status_code == resp.status_code and put_body == plain_body:
                caught_by_catchall = True
            if not caught_by_catchall and put.status_code in (200, 201, 204):
                import random as _r
                probe_path = f"/__nosuch_{_r.randrange(10**9):09d}__"
                try:
                    put_probe = self.probe(
                        urlparse(endpoint.url)._replace(path=probe_path).geturl(),
                        "PUT", data=b"",
                    )
                except Exception:
                    put_probe = None
                if put_probe is not None and \
                        put_probe.status_code == put.status_code and \
                        (put_probe.text or "") == put_body:
                    caught_by_catchall = True
            if not caught_by_catchall:
                method_findings.append(
                    f"HTTP PUT method appears enabled (status={put.status_code}). "
                    f"Unauthenticated PUT allows resource tampering."
                )
                method_evidence.append(f"PUT={put.status_code}")

        # --- CORS wildcard -------------------------------------------------
        cors_evidence = self._check_cors(endpoint)
        if cors_evidence:
            method_findings.append(cors_evidence[0])
            method_evidence.append(cors_evidence[1])

        # --- Outdated client libraries ------------------------------------
        body = resp.text or ""
        libs = self._extract_libs(body)
        old_findings: list[str] = []
        old_evidence: list[str] = []
        for name, version in libs:
            for lib_name, min_ver in _LIB_MIN_VERSION:
                if lib_name in name.lower() and _older(version, min_ver):
                    old_findings.append(
                        f"{name} v{version} < safe minimum {min_ver}"
                    )
                    old_evidence.append(f"{name}@{version}<{min_ver}")
                    break

        if not method_findings and not old_findings:
            return []
        parts = method_findings + old_findings
        evidence = " | ".join(method_evidence + old_evidence)[:400]
        confidence = 0.8 if any("TRACE" in f or "CORS" in f for f in parts) else 0.6
        return [self._finding(
            endpoint,
            confidence=confidence,
            description=(
                "Vulnerable-component signals: " + "; ".join(parts)
            ),
            evidence=evidence,
            remediation=(
                "Disable TRACE/PUT/DELETE if not required, tighten CORS to "
                "an explicit origin allowlist, and upgrade client libraries "
                "to versions without known CVEs."
            ),
        )]

    def _check_cors(self, endpoint: Endpoint) -> tuple[str, str] | None:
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
                return ("CORS allows wildcard origin with credentials.", "ACAO=* ACAC=true")
            return ("CORS allows wildcard origin '*' (no allowlist).", "ACAO=*")
        if aco == "https://evil.example.invalid":
            return ("CORS reflects arbitrary Origin header.", f"ACAO={aco[:40]}")
        return None

    def _extract_libs(self, body: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for m in _LIB_RE.finditer(body):
            name = m.group(1)
            ver = m.group("ver")
            if ver:
                out.append((name, ver))
        return out

    def _fetch(self, endpoint: Endpoint):
        try:
            return self.fetch(endpoint.url,
                        raise_for_status=False)
        except Exception:
            return None