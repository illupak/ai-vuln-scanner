"""Broken Authentication (OWASP A07) detector — active checks.

The existing `auth.py` is passive (cookie flags). This detector actively probes
authentication surfaces for deeper weaknesses:

  1. **Weak password complexity** — register a fresh account with a single-
     character / common password; if accepted, the password policy is missing
     or trivial.
  2. **Default credentials** — try a small list of well-known default creds
     against the login endpoint; success = critical finding.
  3. **JWT 'alg: none' acceptance** — issue an unsigned token with role=admin
     against protected endpoints; if accepted, the verifier is broken.

The detector only runs against auth-shaped endpoints identified by path
regex; on other endpoints it returns [] quickly.
"""
from __future__ import annotations

import re
import time
import uuid
from urllib.parse import urlparse

from src.detectors.base import Detector, AUTH_BROKEN
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


_REGISTER_PATH_RE = re.compile(
    r"(/rest/user/register|/api/users/?register?|/api/v1/(users|register)|"
    r"/api/users$)",
    re.IGNORECASE,
)
_LOGIN_PATH_RE = re.compile(
    r"(/rest/user/login|/api/users/login|/api/v1/login|/rest/admin/login)",
    re.IGNORECASE,
)
_PROTECTED_PATH_RE = re.compile(
    r"(/rest/user/whoami|/api/users/?|/rest/admin|/api/v1/users?)",
    re.IGNORECASE,
)

# Tiny curated list — broad enough to catch lazy defaults, narrow enough not
# to look like a brute-forcer.
_DEFAULT_CREDS = (
    ("admin@juice-sh.op", "admin123"),
    ("admin@example.com", "admin"),
    ("root@example.com", "root"),
    ("test@test.com", "test"),
    ("user@example.com", "password"),
)

# JWT header / payload base64url — alg=none, sub=admin.
_JWT_NONE_HEADER = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
_JWT_NONE_PAYLOAD = (  # {"sub":"admin","role":"admin","iat":1,"exp":9999999999}
    "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImlhdCI6MSwiZXhwIjo5OTk5OTk5OTk5fQ"
)
_JWT_NONE_TOKEN = f"{_JWT_NONE_HEADER}.{_JWT_NONE_PAYLOAD}."


@register
class AuthBrokenDetector(Detector):
    name = "Broken Authentication"
    category = AUTH_BROKEN

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        path = (urlparse(endpoint.url).path or "")
        findings: list[Finding] = []
        if _REGISTER_PATH_RE.search(path):
            f = self._check_weak_password(endpoint)
            if f:
                findings.append(f)
        if _LOGIN_PATH_RE.search(path):
            f = self._check_default_credentials(endpoint)
            if f:
                findings.append(f)
            f = self._check_login_sqli(endpoint)
            if f:
                findings.append(f)
        if _PROTECTED_PATH_RE.search(path):
            f = self._check_jwt_none(endpoint)
            if f:
                findings.append(f)
        return findings

    # ---- helpers ------------------------------------------------------------
    def _post(self, endpoint: Endpoint, body: dict):
        try:
            return self.post(endpoint.url, json_body=body,
                             raise_for_status=False)
        except Exception:
            return None

    def _check_weak_password(self, endpoint: Endpoint) -> Finding | None:
        unique = f"weakpw-{int(time.time())}-{uuid.uuid4().hex[:6]}@example.invalid"
        # Three classic weak passwords. If any of them succeed, the policy is
        # missing — we don't have to find three acceptance points.
        for pw in ("a", "12345678", "password"):
            resp = self._post(endpoint, {"email": unique, "password": pw})
            if resp is None:
                continue
            if resp.status_code in (200, 201):
                # 200/201 + non-empty body -> accepted.
                body = (resp.text or "").lower()
                if "error" not in body and "invalid" not in body and \
                   "weak" not in body and len(body) > 5:
                    return self._finding(
                        endpoint,
                        method="POST",
                        confidence=0.85,
                        description=(
                            f"Registration accepted a weak password "
                            f"(length={len(pw)}, value suppressed). "
                            f"No minimum-length or complexity policy is "
                            f"enforced; brute-force dictionary attacks have "
                            f"a much larger keyspace to work with."
                        ),
                        evidence=f"register status={resp.status_code} "
                                  f"pw_len={len(pw)} body={body[:80]!r}",
                        remediation=(
                            "Enforce minimum length (>=8), mixed character "
                            "classes, and check against a breached-password "
                            "list (e.g. NIST 800-63B Appendix A)."
                        ),
                    )
        return None

    def _check_default_credentials(self, endpoint: Endpoint) -> Finding | None:
        for email, password in _DEFAULT_CREDS:
            resp = self._post(endpoint, {"email": email, "password": password})
            if resp is None:
                continue
            if resp.status_code in (200, 201):
                body = (resp.text or "").strip().lower()
                if any(k in body for k in ("token", "user", "authentication")) and \
                   "invalid" not in body and "error" not in body:
                    return self._finding(
                        endpoint,
                        method="POST",
                        confidence=0.9,
                        description=(
                            f"Default credentials accepted at "
                            f"{urlparse(endpoint.url).path} "
                            f"(email suppressed; password suppressed). "
                            f"Critical: any attacker who reads docs or runs "
                            f"a public default-cred wordlist gains full "
                            f"access."
                        ),
                        evidence=f"login status={resp.status_code} body={body[:80]!r}",
                        remediation=(
                            "Force password change on first login, block "
                            "well-known defaults, and require MFA."
                        ),
                    )
        return None

    def _check_login_sqli(self, endpoint: Endpoint) -> Finding | None:
        """Probe the login endpoint for classic SQLi auth bypass.

        Lesson from the S19 manual comparison (finding V-01): the manual
        pentest logged in as admin with ``' OR 1=1--`` in the email field
        because the tool never POSTed SQLi payloads to the login endpoint —
        it only fuzzed GET query params. If the injected payload yields the
        same authenticated response as a real credential, the login query
        is injectable: an attacker needs no password at all.

        Safe: only two payloads, only on login-shaped paths, no state
        changes (a successful injection is itself the proof).
        """
        payloads = (
            {"email": "' OR 1=1--", "password": "no-such-password"},
            {"email": "admin' OR '1'='1", "password": "no-such-password"},
        )
        for body in payloads:
            resp = self._post(endpoint, body)
            if resp is None:
                continue
            if resp.status_code in (200, 201):
                text = (resp.text or "").strip()
                low = text.lower()
                # Same acceptance signal the default-creds check uses: a
                # token/user payload without an error marker. A bogus email
                # returning 200 + token means the WHERE clause was bypassed.
                if ("token" in low or "user" in low or "authentication" in low) \
                        and "invalid" not in low and "error" not in low:
                    return self._finding(
                        endpoint,
                        method="POST",
                        category="sqli",
                        owasp="A03",
                        confidence=0.9,
                        description=(
                            "SQL injection in login: an injected email "
                            f"({body['email']!r}) with a bogus password was "
                            "accepted and returned an authenticated "
                            "response. The login query concatenates user "
                            "input into SQL without parameterization — "
                            "full authentication bypass."
                        ),
                        evidence=(
                            f"login status={resp.status_code} "
                            f"payload={body['email']!r} body={text[:120]!r}"
                        ),
                        remediation=(
                            "Use parameterized queries / prepared statements "
                            "for the login lookup; never concatenate email "
                            "into SQL. Apply allow-list validation to email "
                            "input and rate-limit login attempts."
                        ),
                    )
        return None

    def _check_jwt_none(self, endpoint: Endpoint) -> Finding | None:
        # Only meaningful if the endpoint expects a Bearer token; an unauth
        # request usually returns 200 with empty user — that's NOT acceptance.
        resp_anon = self._fetch_auth(endpoint, token=None)
        if resp_anon is None or resp_anon.status_code != 200:
            return None
        anon_body = (resp_anon.text or "").strip()
        # Verify there's something interesting to elevate — an anonymous
        # response that's identical to an admin one means the endpoint is
        # fully unauth and we don't need JWT-none to prove anything.
        resp_signed = self._fetch_auth(endpoint, token=_JWT_NONE_TOKEN)
        if resp_signed is None:
            return None
        if resp_signed.status_code == 200:
            body = (resp_signed.text or "").strip()
            # If the response is the SAME as anonymous, this endpoint has
            # no auth at all (an Access Control bug, not a JWT bug) — let
            # the BAC detector handle it. We only flag here if the
            # unsigned-token response looks like an authenticated user
            # (contains user/role/email fields, or differs from anon).
            if body != anon_body and (
                re.search(r"\b(user|email|role|admin)\b", body, re.IGNORECASE) or
                "id" in body
            ):
                return self._finding(
                    endpoint,
                    method="GET",
                    confidence=0.85,
                    description=(
                        "Protected endpoint accepts an unsigned JWT "
                        "(alg=none). The server-side verifier skips "
                        "signature checking when alg=none, which lets any "
                        "attacker forge an admin token."
                    ),
                    evidence=f"anon_len={len(anon_body)} auth_len={len(body)} "
                              f"auth={body[:120]!r}",
                    remediation=(
                        "Reject tokens with alg=none; require RS256/HS256 "
                        "and verify signatures explicitly."
                    ),
                )
        return None

    def _fetch_auth(self, endpoint: Endpoint, token: str | None):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            return self.fetch(endpoint.url,
                        headers=headers, raise_for_status=False)
        except Exception:
            return None