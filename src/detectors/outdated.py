"""Vulnerable and Outdated Components (OWASP A06) detector.

Passive banner/version disclosure check — no payloads:
  - Flags Server / X-Powered-By / framework headers that reveal a product
    name and (especially) a version string, which attackers use to select
    known CVEs. Findings are Info-level; they point at components worth
    manual version-CVE comparison.
"""
from __future__ import annotations

import re

from src.detectors.base import Detector, OUTDATED
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

# Headers that disclose server/framework identity.
DISCLOSURE_HEADERS: tuple[str, ...] = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)

_VERSION_RE = re.compile(r"\d+\.\d+")

# Well-known products often seen in banners (informative only).
KNOWN_PRODUCTS = (
    "apache", "nginx", "iis", "express", "jetty", "tomcat",
    "openresty", "caddy", "gunicorn", "uvicorn", "php", "python",
    "node", "wordpress", "drupal", "jira", "confluence", "next.js",
)


@register
class OutdatedDetector(Detector):
    name = "Vulnerable and Outdated Components"
    category = OUTDATED

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self.fetch(endpoint.url, raise_for_status=False)
        if resp is None:
            return []
        headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
        disclosed: list[dict] = []
        for hname in DISCLOSURE_HEADERS:
            value = headers.get(hname)
            if not value:
                continue
            low = value.lower()
            has_version = bool(_VERSION_RE.search(value))
            known = any(p in low for p in KNOWN_PRODUCTS)
            if not (has_version or known):
                continue
            disclosed.append({
                "header": hname,
                "value": value,
                "has_version": has_version,
                "known_product": known,
            })
        if not disclosed:
            return []
        return [self._finding(
            endpoint,
            confidence=0.5,
            evidence="; ".join(
                f"{d['header']}: {d['value']}" for d in disclosed
            ),
            description=(
                "Component identity disclosed via response header(s): "
                + "; ".join(
                    f"{d['header']}='{d['value']}'"
                    + (" (version string)" if d["has_version"] else "")
                    for d in disclosed
                )
                + ". Version strings let attackers look up known CVEs for "
                  "that exact build; product names aid targeted exploit "
                  "selection. Manually compare versions against current "
                  "advisories and patch if outdated."
            ),
            remediation=(
                "Remove verbose server/framework headers and keep "
                "components patched to a supported version."
            ),
            raw={"disclosed_components": disclosed},
        )]
