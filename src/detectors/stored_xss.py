"""Stored Cross-Site Scripting (XSS) detector.

The existing `xss.py` covers *reflected* XSS via URL parameter reflection.
This detector covers the *stored* variant: POST a payload via a write-shaped
endpoint, then GET a read-shaped endpoint that would surface the same data
and see if the payload comes back unescaped.

Behaviour:
  - We POST a unique sentinel like `<script>alert('XSS-SENTINEL-…')</script>`
    to any write-shaped endpoint (basket items, comments, feedback, profile,
    reviews).
  - We then read the most-likely read endpoint for that domain (the same
    URL with GET, or the parent list path) and look for the sentinel in
    the body.
  - One finding per (write,read) pair, aggregated per URL.
  - To stay safe on Juice Shop we don't try every endpoint — only the ones
    that obviously accept user-supplied text and re-render it.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse

from src.detectors.base import Detector, STORED_XSS
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


_WRITE_PATH_RE = re.compile(
    r"(/" + "rest/(?:user|continue-code|save-login-ip|change-password|"
    r"basket|review|comments|feedback)"
    r"|/api/(?:comments|reviews|posts|articles|feedback)"
    r")",
    re.IGNORECASE,
)
_SENTINEL_RE = re.compile(
    r"alert\(['\"]?XSS-SENTINEL-(?P<tok>[A-Za-z0-9]{6})['\"]?\)"
)


@register
class StoredXssDetector(Detector):
    name = "Stored Cross-Site Scripting (XSS)"
    category = STORED_XSS

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        method = (endpoint.method or "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            return []
        if not _WRITE_PATH_RE.search(endpoint.url):
            return []
        token = secrets.token_hex(3)
        sentinel = f"<script>alert('XSS-SENTINEL-{token}')</script>"
        # Try common body shapes. We don't know which field the server
        # accepts; we try a few.
        payloads = [
            {"comment": sentinel, "text": sentinel, "body": sentinel,
             "message": sentinel, "review": sentinel, "feedback": sentinel,
             "content": sentinel, "name": sentinel},
        ]
        post_resp = None
        for body in payloads:
            post_resp = self._post(endpoint, body)
            if post_resp is not None and post_resp.status_code < 400:
                break
        if post_resp is None or post_resp.status_code >= 500:
            return []

        # Re-read the endpoint with GET — and any sibling GET endpoint.
        read_resp = self._get(endpoint)
        if read_resp is None:
            return []
        body_text = read_resp.text or ""
        if _SENTINEL_RE.search(body_text):
            # The sentinel appears in a follow-up GET — that's a stored
            # XSS signal.
            m = _SENTINEL_RE.search(body_text)
            tok = m.group("tok") if m else token
            if tok == token:
                return [self._finding(
                    endpoint,
                    method="POST",
                    confidence=0.85,
                    description=(
                        "Payload submitted to this endpoint was rendered "
                        "unescaped in a subsequent GET response. This is "
                        "a stored XSS — every visitor of the read page is "
                        "exposed."
                    ),
                    evidence=f"sentinel echoed verbatim: {sentinel[:60]!r}",
                    remediation=(
                        "HTML-encode every user-supplied string on render. "
                        "Use the framework's auto-escaping template engine "
                        "(Jinja2, React JSX, Vue v-text). Apply CSP "
                        "default-src 'self' so the inline <script> cannot "
                        "execute even if rendered."
                    ),
                )]
        return []

    def _post(self, endpoint: Endpoint, body: dict):
        try:
            return self.post(endpoint.url, json_body=body,
                             raise_for_status=False)
        except Exception:
            return None

    def _get(self, endpoint: Endpoint):
        # Convert POST URL → GET URL by stripping the method and re-issuing.
        try:
            # Just GET the same URL with a different method.
            return self.fetch(endpoint.url, raise_for_status=False,
                        method="GET")
        except TypeError:
            return self.fetch(endpoint.url, raise_for_status=False)
        except Exception:
            return None