"""Sensitive Path detector (A05 - Security Misconfiguration / A01 - Broken Access Control).

Probes for common sensitive files, directories, and management endpoints that
should not be publicly accessible (e.g., /ftp, /admin, .env, .git, /metrics).
"""
from __future__ import annotations

import logging
from urllib.parse import urlparse, urlunparse

from src.detectors.base import Detector, SENSITIVE
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

log = logging.getLogger(__name__)

# Sensitive paths to probe.
# A01: Broken Access Control (sensitive data/admin areas)
# A05: Security Misconfiguration (leaked config/meta)
# Deliberately EXCLUDED: /robots.txt, /health, /status, /version — public
# or benign by design; flagging them would be noise.
SENSITIVE_PATHS: tuple[str, ...] = (
    "/ftp",
    "/admin",
    "/administration",
    "/dashboard",
    "/.env",
    "/.git/config",
    "/.ssh/id_rsa",
    "/backup",
    "/backups",
    "/config",
    "/settings",
    "/metrics",
    "/prometheus",
    "/phpmyadmin",
    "/server-status",
    "/.htaccess",
    "/web.config",
)

@register
class PathDetector(Detector):
    name = "Sensitive Path Discovery"
    category = SENSITIVE

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        # Only probe from the ROOT of the target URL to avoid N^2 requests
        # (probing /ftp relative to /api/Products/1/items is usually redundant).
        parsed = urlparse(endpoint.url)
        if parsed.path and parsed.path != "/":
            return []

        findings: list[Finding] = []
        base_url = urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))

        for path in SENSITIVE_PATHS:
            url = base_url + path
            resp = self.fetch(url, raise_for_status=False)
            if resp is None:
                continue

            # Signal: 200 OK or 301/302 Redirect for a sensitive path.
            # (Redirects often point to a login page or the actual dashboard).
            if resp.status_code in (200, 301, 302):
                # Filter out the common "SPA shell" false positive: if the path
                # returns the exact same body size as the root /, it's probably
                # just the SPA router catching the path.
                root_resp = self.fetch(base_url, raise_for_status=False)
                if root_resp and abs(len(resp.text) - len(root_resp.text)) < 10:
                    continue

                findings.append(
                    self._finding(
                        endpoint,
                        url=url,
                        param="",
                        confidence=0.8,
                        evidence=f"Path '{path}' returned status {resp.status_code}",
                        description=(
                            f"Sensitive path '{path}' is accessible (Status {resp.status_code}). "
                            "This may expose administrative interfaces, sensitive files, or "
                            "configuration data."
                        ),
                        raw={"path": path, "status": resp.status_code, "length": len(resp.text)},
                    )
                )
        return findings
