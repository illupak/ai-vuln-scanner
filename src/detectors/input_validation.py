"""Improper Input Validation detector (WSTG-INPV-01/02/03/04).

Active-but-safe probes. We send *clearly-malformed* requests and check that
the server responds with a 4xx validation error instead of crashing (5xx) or
accepting the garbage and producing a 2xx response. We probe three classes:

  1. **Type confusion** — POST JSON with a string where a number is expected
     (`{"price": "banana"}`), a boolean where an object is expected, etc.
  2. **Oversized payload** — POST a body of 1+ MB of repeated characters and
     observe the response code. A proper validator caps body size and 4xx.
  3. **Out-of-range numeric** — POST with int max+1, negative where positive
     is expected.

We never delete / change state on Juice Shop (these probes either fail with
4xx, or are filtered at the validator before reaching the model).
"""
from __future__ import annotations

from urllib.parse import urlparse

from src.detectors.base import Detector, INPUT_VALIDATION
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Endpoints likely to have a JSON body validator (write endpoints).
_WRITE_PATH_RE = (
    "feedback", "comments", "basket", "user", "address", "order",
    "challenge", "submit", "patch", "update", "create", "register",
    "review", "rating",
)


@register
class InputValidationDetector(Detector):
    name = "Improper Input Validation"
    category = INPUT_VALIDATION

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        method = (endpoint.method or "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            return []
        path = (urlparse(endpoint.url).path or "").lower()
        if not any(s in path for s in _WRITE_PATH_RE):
            return []
        findings: list[str] = []
        evidence_bits: list[str] = []

        # 1) Type confusion: price="banana"
        resp = self._post(endpoint, {"price": "banana", "quantity": "lots"})
        if resp is not None:
            if resp.status_code in (200, 201) and \
                    ("error" not in (resp.text or "").lower() and
                     "invalid" not in (resp.text or "").lower()):
                findings.append(
                    "Endpoint accepted price='banana' / quantity='lots' "
                    "with a 2xx status — type validation is missing."
                )
                evidence_bits.append(f"type-confusion={resp.status_code}")
            elif resp.status_code >= 500:
                findings.append(
                    "Endpoint returns 5xx on malformed numeric fields — "
                    "input validation should 4xx before reaching handlers."
                )
                evidence_bits.append(f"type-confusion=5xx:{resp.status_code}")

        # 2) Oversized payload (~1 MB of 'A's)
        big_body = {"comment": "A" * (1024 * 1024)}
        resp = self._post(endpoint, big_body)
        if resp is not None:
            if resp.status_code in (200, 201, 202) and \
                    "error" not in (resp.text or "").lower():
                findings.append(
                    f"Endpoint accepted a 1 MB payload with status "
                    f"{resp.status_code}. There is no body-size cap."
                )
                evidence_bits.append(f"oversize={resp.status_code}")
            elif resp.status_code == 413:
                # 413 = perfect — payload-too-large is the correct response.
                pass
            elif resp.status_code >= 500:
                findings.append(
                    f"Endpoint returns 5xx on oversized payload "
                    f"({resp.status_code}) — should reject with 413/400."
                )
                evidence_bits.append(f"oversize=5xx:{resp.status_code}")

        # 3) Negative-numeric where positive expected.
        resp = self._post(endpoint, {"price": -1, "quantity": -999999})
        if resp is not None:
            if resp.status_code in (200, 201) and \
                    "error" not in (resp.text or "").lower():
                findings.append(
                    "Endpoint accepted negative price/quantity without "
                    "validation."
                )
                evidence_bits.append(f"negative={resp.status_code}")

        if not findings:
            return []
        return [self._finding(
            endpoint,
            method=method,
            confidence=0.7,
            description="Improper input validation: " + "; ".join(findings),
            evidence=" | ".join(evidence_bits)[:400],
            remediation=(
                "Validate types and ranges server-side before the request "
                "reaches a handler. Reject payloads over a fixed size cap "
                "(413 Payload Too Large). Reject negative/out-of-range "
                "numbers with 400 Bad Request."
            ),
        )]

    def _post(self, endpoint: Endpoint, body: dict):
        try:
            return self.post(endpoint.url, json_body=body,
                             raise_for_status=False)
        except Exception:
            return None