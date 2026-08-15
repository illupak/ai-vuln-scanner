"""Insecure Deserialization detector (OWASP A08:2021).

Read-only checks. We never attempt to actually deserialize a forged payload
that would side-effect the target. Instead, we look for three classes of
evidence on responses:

  1. **JWT / cookie integrity missing** — JWTs without signature segments,
     JWTs with `alg=none` advertised in their header (`eyJhbGciOiJub25lIn0`),
     unsigned cookies (no Secure/HttpOnly/SameSite).
  2. **Prototype-pollution-style fields in JSON responses** — keys like
     `__proto__`, `constructor`, `prototype` echoed back from a write
     endpoint (sign that the server trusted user JSON deeply).
  3. **Serialized Python pickle / PHP serialization prefix** — a stray
     pickle opcode (`\x80\x04`) or PHP `O:8:"stdClass":` in the body is
     almost always a bug.

Aggregate one finding per endpoint.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, DESERIALIZATION
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# JWT header base64url of {"alg":"none"} — the textbook insecure token.
_JWT_NONE_HEADER = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"

# Loose JWT regex.
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.([A-Za-z0-9_-]{0,200})\.([A-Za-z0-9_-]{0,200})")

# JSON field names suggesting prototype pollution (Node).
_PROTO_POLLUTION_RE = re.compile(
    r"\"(__proto__|constructor|prototype)\"\s*:",
    re.IGNORECASE,
)

# Python pickle starts with \x80 followed by a version byte.
_PICKLE_RE = re.compile(r"\x80[\x02-\x05]")
# PHP serialization: O:<digits>:"ClassName":<n>:{...}  or  a:<n>:{...}
_PHP_SER_RE = re.compile(r"\b(O:\d+:|a:\d+:\{|s:\d+:\\\"|C:\d+:)")

# Java serialized object's magic bytes (0xAC ED 00 05).
_JAVA_SER_RE = re.compile(r"\xac\xed\x00\x05")

# Cookie names commonly set by auth flows.
_SENSITIVE_COOKIES = (
    "session", "sessionid", "phpsessid", "auth", "token", "jwt",
    "access_token", "refresh_token", "remember_me",
)


@register
class DeserializationDetector(Detector):
    name = "Insecure Deserialization"
    category = DESERIALIZATION

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        resp = self._fetch(endpoint)
        if resp is None:
            return []
        body = resp.text or ""
        headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
        path = (urlparse(endpoint.url).path or "").lower()

        issues: list[str] = []
        evidence: list[str] = []

        # --- JWT alg=none header (decode first segment) --------------------
        # Look for any JWT in the body; if its decoded header says alg=none,
        # the server might accept forged tokens.
        for m in _JWT_RE.finditer(body):
            token = m.group(0)
            # Decode first segment.
            head = token.split(".", 1)[0]
            try:
                import base64
                pad = "=" * (-len(head) % 4)
                decoded = base64.urlsafe_b64decode(head + pad).decode(
                    "utf-8", errors="replace"
                )
            except Exception:
                decoded = ""
            if '"alg":"none"' in decoded.replace(" ", "") or \
                    '"alg":"None"' in decoded.replace(" ", ""):
                issues.append(
                    "Server issued an unsigned JWT (alg=none). Attackers "
                    "can forge tokens that the verifier will accept."
                )
                evidence.append(f"jwt-none header={decoded[:80]!r}")
                break

        # --- Prototype pollution echoes -------------------------------------
        if _PROTO_POLLUTION_RE.search(body):
            issues.append(
                "Response contains __proto__ / constructor / prototype "
                "fields — the server trusted user-supplied JSON deeply."
            )
            evidence.append("proto-pollution")

        # --- Pickle / PHP / Java serialized payloads in body ----------------
        if _PICKLE_RE.search(body):
            issues.append(
                "Response body contains Python pickle opcodes — pickle "
                "deserialization is RCE if attacker-controlled."
            )
            evidence.append("pickle-bytes")
        if _PHP_SER_RE.search(body):
            issues.append(
                "Response body contains PHP serialize() shape."
            )
            evidence.append("php-serialize")
        if _JAVA_SER_RE.search(body):
            issues.append(
                "Response body starts with Java ObjectStream magic "
                "(0xACED0005)."
            )
            evidence.append("java-serialize")

        # --- Cookie security on auth-shaped endpoints ----------------------
        # Check EVERY set-cookie on this endpoint for the common auth names.
        # Path-based filter is a soft hint: even at /, a session= cookie is
        # interesting.
        for name, value in self._parse_set_cookies(headers):
            if name.lower() not in _SENSITIVE_COOKIES:
                continue
            flags = []
            if "secure" not in value.lower():
                flags.append("Missing Secure")
            if "httponly" not in value.lower():
                flags.append("Missing HttpOnly")
            if "samesite" not in value.lower():
                flags.append("Missing SameSite")
            if flags:
                issues.append(
                    f"Auth cookie '{name}' missing: " + ", ".join(flags)
                )
                evidence.append(f"cookie-{name}={'|'.join(flags)}")

        if not issues:
            return []
        return [self._finding(
            endpoint,
            confidence=0.75,
            description="Insecure-deserialization signals: " + "; ".join(issues),
            evidence=" | ".join(evidence)[:400],
            remediation=(
                "Reject JWTs with alg=none (require RS256/HS256 + verify "
                "signature). Strip __proto__/constructor keys server-side. "
                "Never deserialize attacker-controlled bytes with pickle / "
                "Java ObjectInputStream. Set Secure/HttpOnly/SameSite on "
                "session cookies."
            ),
        )]

    def _parse_set_cookies(self, headers: dict[str, str]) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        # requests collapses Set-Cookie into 'Set-Cookie' (single value) or
        # 'set-cookie' (list). Handle both.
        raw = headers.get("set-cookie") or headers.get("Set-Cookie")
        if raw is None:
            return out
        if isinstance(raw, list):
            cookies = raw
        else:
            cookies = [c for c in raw.split("\n") if c.strip()]
        for c in cookies:
            name = c.split("=", 1)[0].strip()
            rest = c.split("=", 1)[1] if "=" in c else ""
            out.append((name, rest))
        return out

    def _fetch(self, endpoint: Endpoint):
        try:
            return self.fetch(endpoint.url,
                        raise_for_status=False)
        except Exception:
            return None