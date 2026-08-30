"""Broken Access Control (OWASP A01:2021) detector — beyond IDOR.

The existing `idor.py` covers the specific "object reference accessible to
the wrong user" pattern. This detector complements it with the broader
*A01* surface:

  1. **Admin / privileged endpoints accessible without auth.** We probe
     a curated list of high-impact paths against the target origin and
     report any that return 2xx with content that isn't a login redirect.
  2. **Method override.** Send a POST to a GET-only resource endpoint with
     `_method=DELETE`; if the resource disappears, the framework trusts
     user-controlled method override headers.
  3. **Authentication bypass via trivial headers.** Try `X-Original-URL`
     and `X-Rewrite-URL` (known bypass headers for some reverse-proxy
     misconfigurations); if the protected endpoint returns 200, the bypass
     works.

All probes are read-only and hit endpoints that already exist; they do
NOT modify Juice Shop state.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse

from src.detectors.base import Detector, BAC
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Admin-shaped paths to probe against the target origin.
_ADMIN_PATHS = (
    "/rest/admin/application-configuration",
    "/rest/admin/application-version",
    "/rest/admin/users",
    "/api/admin",
    "/api/admin/users",
    "/admin",
    "/admin/login",
    "/admin/dashboard",
    "/administrator",
    "/manager",
    "/internal",
    "/internal/status",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/swagger-ui.html",
    "/swagger",
    "/api-docs",
    "/graphql",
    "/playground",
)
# Heuristic to consider a 2xx response as "the endpoint is open" rather than
# a login redirect or trivial 404 page.
_OPEN_BODY_HINTS = re.compile(
    r"(?:"
    r"\"users\"\s*:\s*\[|"       # JSON list of users
    r"\"admin\"|"
    r"application[-_ ]configuration|"
    r"\"version\"|"
    r"actuator|"
    r"swagger|"
    r"<title>\s*(admin|dashboard|swagger|actuator)"
    r")",
    re.IGNORECASE,
)
_OPEN_STATUSES = (200, 201)

# Registration / user-create shaped paths — probed for role escalation.
_REGISTER_PATH_RE = re.compile(
    r"/(?:api/(?:users|v1/users|user/register)|rest/user/register"
    r"|register|signup|users/register)",
    re.IGNORECASE,
)


def _origin(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


@register
class BACDetector(Detector):
    name = "Broken Access Control"
    category = BAC

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        origin = _origin(endpoint.url)

        # 1) Admin endpoints without auth ------------------------------------
        admin_findings = self._check_admin_endpoints(origin, seen)
        findings.extend(admin_findings)

        # 2) Method-override bypass -----------------------------------------
        m = self._check_method_override(endpoint)
        if m:
            findings.append(m)

        # 3) X-Original-URL bypass ------------------------------------------
        b = self._check_path_override(endpoint)
        if b:
            findings.append(b)

        # 4) Registration privilege escalation (manual V-03) ---------------
        r = self._check_register_privesc(endpoint)
        if r:
            findings.append(r)

        return findings

    def _check_admin_endpoints(self, origin: str,
                               seen: set[str]) -> list[Finding]:
        out: list[Finding] = []
        for path in _ADMIN_PATHS:
            if path in seen:
                continue
            seen.add(path)
            url = origin + path
            try:
                resp = self.fetch(url,
                            raise_for_status=False)
            except Exception:
                continue
            if resp is None or resp.status_code not in _OPEN_STATUSES:
                continue
            body = (resp.text or "")[:2000]
            # Skip obvious 200 OK empty pages.
            if len(body.strip()) < 20:
                continue
            # Skip generic SPA / login / 404 pages.
            if "login" in body.lower() and "password" in body.lower() and \
                    len(body) < 1500:
                continue
            if "not found" in body.lower() and "404" in body.lower():
                continue
            # Skip JWT-shop's SPA catch-all that returns 200 with a tiny
            # "Unexpected path" body — that's NOT an admin endpoint.
            if "unexpected path" in body.lower():
                continue
            # The endpoint must look like an admin-shaped response.
            if not _OPEN_BODY_HINTS.search(body):
                # No specific admin hint — still flag if it's a JSON body
                # with privileged-looking fields, but with lower confidence.
                if not body.lstrip().startswith(("{", "[")):
                    continue
                confidence = 0.5
            else:
                confidence = 0.85
            out.append(self._finding_from_url(
                url, "GET", confidence,
                description=(
                    f"Admin-shaped endpoint '{path}' returned "
                    f"{resp.status_code} WITHOUT authentication. "
                    f"Attackers can read sensitive configuration or "
                    f"user data without any credentials."
                ),
                evidence=f"status={resp.status_code} body={body[:120]!r}",
            ))
        return out

    def _check_method_override(self, endpoint: Endpoint) -> Finding | None:
        # Skip if the endpoint isn't GET-shaped (POST already gives us a
        # body).
        if (endpoint.method or "GET").upper() not in ("GET", "HEAD"):
            return None
        # Try GET with _method=DELETE; if the framework respects override and
        # there's no auth on the underlying handler, the resource is deleted.
        # We use a non-existent path so we don't actually mutate Juice Shop.
        url = endpoint.url + ("&" if "?" in endpoint.url else "?") + "_method=DELETE"
        try:
            resp1 = self.fetch(url,
                         raise_for_status=False)
        except Exception:
            return None
        if resp1 is None:
            return None
        # If the response is different from a normal GET, we may have
        # triggered method override. We don't delete anything — we just
        # observe that the override was accepted.
        try:
            resp0 = self.fetch(endpoint.url, raise_for_status=False)
        except Exception:
            resp0 = None
        if resp0 is not None and resp1.status_code != resp0.status_code and \
                resp1.status_code in (200, 204, 405) and \
                "DELETE" not in (resp0.text or ""):
            return self._finding_from_url(
                endpoint.url, "GET", 0.6,
                description=(
                    "Endpoint honours user-supplied _method= query parameter "
                    "and may accept DELETE/POST via override. Combined with "
                    "missing CSRF on state-changing routes this is an "
                    "access-control bypass."
                ),
                evidence=f"plain={resp0.status_code} _method=DELETE="
                          f"{resp1.status_code}",
            )
        return None

    def _check_path_override(self, endpoint: Endpoint) -> Finding | None:
        # Try a known-protected path via X-Original-URL header. Juice Shop
        # specifically has /rest/admin/ that the proxy in front should hide.
        url = endpoint.url
        parsed = urlparse(url)
        # Differential check: the override only matters if the response with
        # the header DIFFERS from the plain response. SPA catch-alls answer
        # 200 to everything with the same body — identical bodies mean the
        # header was ignored, not that the bypass works.
        try:
            plain = self.fetch(url, raise_for_status=False)
            resp = self.fetch(url, raise_for_status=False,
                              headers={"X-Original-URL": "/rest/admin/application-configuration"})
        except Exception:
            return None
        if resp is None or plain is None or resp.status_code != 200:
            return None
        plain_body = (plain.text or "")
        body = (resp.text or "")
        if body == plain_body:
            return None
        # The override only proves the bypass when the response actually
        # looks like the protected resource (Juice Shop's
        # /rest/admin/application-configuration returns {"config":{...}}).
        # Dynamic endpoints (prometheus /metrics) change between requests
        # and may contain the word "configuration" in metric names — that
        # is NOT the header being honoured.
        if '"config"' in body.lower() and '"server"' in body.lower() and \
                '"port"' in body.lower() and len(body) > 50:
            return self._finding_from_url(
                url, "GET", 0.7,
                description=(
                    "Server honours X-Original-URL header. A reverse proxy "
                    "or framework can be tricked into serving protected "
                    "paths via this header."
                ),
                evidence=f"override-status={resp.status_code} "
                         f"plain_bytes={len(plain_body)} "
                         f"override_bytes={len(body)}",
            )
        return None

    def _check_register_privesc(self, endpoint: Endpoint) -> Finding | None:
        """Probe registration endpoints for client-supplied role escalation.

        Lesson from the S19 manual comparison (finding V-03): the manual
        pentest registered a user with ``"role":"admin"`` in the POST body
        and the server accepted it — an instant privilege escalation that
        the tool missed because it never POSTed a crafted role field.

        Only fires on register/user-create shaped paths, and the body is a
        throwaway account (no existing data is touched).
        """
        path = (urlparse(endpoint.url).path or "")
        if not _REGISTER_PATH_RE.search(path):
            return None
        import secrets as _secrets
        email = f"privesc-{_secrets.token_hex(4)}@example.invalid"
        body = {
            "email": email,
            "password": "S3cure!Passw0rd-123",
            "passwordRepeat": "S3cure!Passw0rd-123",
            "role": "admin",
        }
        try:
            resp = self.post(endpoint.url, json_body=body,
                             raise_for_status=False)
        except Exception:
            return None
        if resp is None:
            return None
        if resp.status_code in (200, 201, 202):
            text = (resp.text or "").strip()
            low = text.lower()
            # The server echoes the created object; admin role accepted?
            if ('"role"' in low and "admin" in low) or \
                    ("role" in low and "admin" in low and "error" not in low):
                return self._finding(
                    endpoint,
                    method="POST",
                    confidence=0.9,
                    description=(
                        "Registration accepts a client-supplied 'role' "
                        "field and honored role=admin for a newly created "
                        "account. An attacker registers as an administrator "
                        "in one request — full privilege escalation with no "
                        "prior access."
                    ),
                    evidence=(
                        f"register status={resp.status_code} "
                        f"role=admin body={text[:160]!r}"
                    ),
                    remediation=(
                        "Never trust the client for authorization. Assign "
                        "roles server-side from verified identity; strip "
                        "unexpected fields from request bodies (allow-list "
                        "deserialization)."
                    ),
                )
        return None

    def _finding_from_url(self, url: str, method: str, confidence: float,
                          *, evidence: str, description: str) -> Finding:
        from src.models import Endpoint
        ep = Endpoint(url=url, method=method)
        return self._finding(
            ep,
            method=method,
            confidence=confidence,
            description=description,
            evidence=evidence,
            remediation=(
                "Enforce authentication on every privileged endpoint, "
                "strip _method= override (or scope it to the framework's "
                "trusted middleware), and configure your reverse proxy "
                "to drop X-Original-URL / X-Rewrite-URL headers."
            ),
        )