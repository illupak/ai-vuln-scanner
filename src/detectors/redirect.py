"""Unvalidated Redirects / Forwards (legacy OWASP A01) detector.

Looks for endpoints that accept a `redirect` / `url` / `returnUrl` / `next`
parameter and follow it without an allowlist. Two complementary checks:

  1. **Same-origin GET probe** — for endpoints discovered as GET with
     redirect-shaped query params, follow the redirect and check whether
     the `Location` header targets an external (off-host) URL.
  2. **Off-host POST probe** — POST a known external URL in the same param
     and look for a 30x whose `Location` targets the external host. This
     catches login-driven redirects (the most common real-world pattern).

External-host matching is strict: external = different scheme or different
registrable domain.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse

from src.detectors.base import Detector, REDIRECT
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


_REDIRECT_PARAMS = (
    "redirect", "redirect_uri", "redirectUrl", "redirect_url",
    "url", "returnUrl", "return_url", "next", "continue", "goto", "to",
    "RelayState", "callback", "callbackUrl", "callback_url",
    "dest", "destination", "forward", "target",
)
_PARAM_RE = re.compile(
    r"[?&](" + "|".join(re.escape(p) for p in _REDIRECT_PARAMS) + r")=([^&\s#]+)",
    re.IGNORECASE,
)

_EXTERNAL_HOST = "evil.example.invalid"
_EXTERNAL_URL = f"https://{_EXTERNAL_HOST}/phish"


def _registrable(host: str) -> str:
    """Coarse registrable-domain match: foo.bar.example.com -> example.com."""
    if not host:
        return ""
    parts = host.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def _is_external(base_url: str, target: str) -> bool:
    """True iff `target` resolves to a different registrable domain or scheme
    than `base_url`, OR targets a known external test host."""
    try:
        base = urlparse(base_url)
        tgt = urlparse(target)
    except Exception:
        return False
    if not tgt.netloc:
        return False
    if tgt.netloc.lower() == _EXTERNAL_HOST:
        return True
    if tgt.scheme and base.scheme and tgt.scheme != base.scheme:
        return True
    return _registrable(base.netloc) != _registrable(tgt.netloc)


@register
class RedirectDetector(Detector):
    name = "Unvalidated Redirects"
    category = REDIRECT

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        url = endpoint.url
        parsed = urlparse(url)
        params = _PARAM_RE.findall(url)
        if not params:
            return []
        findings: list[Finding] = []
        for name, _value in params:
            # 1) Re-fetch the URL with our external URL injected into this
            #    specific param. Don't clobber other params.
            test_url = self._inject(url, name, _EXTERNAL_URL)
            f1 = self._check_get(test_url, name)
            if f1:
                findings.append(f1)
                continue  # don't also POST — one finding per (url,param)
            f2 = self._check_post(url, name)
            if f2:
                findings.append(f2)
        return findings

    def _inject(self, url: str, name: str, value: str) -> str:
        # Replace the FIRST occurrence of name=... — leave other params alone.
        pattern = re.compile(
            r"([?&])(" + re.escape(name) + r")=[^&\s#]*",
            re.IGNORECASE,
        )
        new_value = value.replace("#", "%23")
        out, n = pattern.subn(
            lambda m: f"{m.group(1)}{m.group(2)}={new_value}", url, count=1
        )
        if n:
            return out
        # If the param wasn't in the URL (it came from a JS placeholder),
        # append it cleanly.
        sep = "&" if ("?" in url) else "?"
        return f"{url}{sep}{name}={new_value}"

    def _check_get(self, url: str, name: str) -> Finding | None:
        try:
            resp = self.fetch(url,
                       raise_for_status=False, allow_redirects=False)
        except Exception:
            return None
        if resp is None:
            return None
        if resp.status_code not in (301, 302, 303, 307, 308):
            return None
        loc = resp.headers.get("Location", "") or resp.headers.get("location", "")
        if not loc or not _is_external(url, loc):
            return None
        return self._make_finding(url, name, "GET", resp.status_code, loc)

    def _check_post(self, url: str, name: str) -> Finding | None:
        try:
            resp = self.post(url, json_body={name: _EXTERNAL_URL},
                             raise_for_status=False, allow_redirects=False)
        except Exception:
            return None
        if resp is None:
            return None
        if resp.status_code not in (301, 302, 303, 307, 308):
            return None
        loc = resp.headers.get("Location", "") or resp.headers.get("location", "")
        if not loc or not _is_external(url, loc):
            return None
        return self._make_finding(url, name, "POST", resp.status_code, loc)

    def _make_finding(self, url: str, name: str, method: str,
                      status: int, location: str) -> Finding:
        # Build an ad-hoc Finding without an Endpoint — used for injected
        # probe URLs that aren't in the crawl set.
        from src.models import Endpoint
        ep = Endpoint(url=url, method=method)
        return self._finding(
            ep,
            method=method,
            param=name,
            evidence=f"status={status} Location={location[:120]}",
            description=(
                f"Parameter '{name}' is followed without an allowlist: "
                f"{method} returned {status} -> Location='{location[:80]}' "
                f"which points off-host. An attacker can use this endpoint "
                f"as an open redirect to phish users or bypass link "
                f"filters."
            ),
            remediation=(
                "Validate the redirect target against a strict allowlist "
                "(scheme + registrable domain) or only accept relative paths."
            ),
            confidence=0.9,
        )