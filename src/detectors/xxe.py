"""XML External Entities (OWASP A05/A04, WSTG-INPV-07) detector.

Active probe: for endpoints that accept XML payloads (POST/PUT with an XML-
shaped response or `Content-Type: application/xml` advertised), try a
benign XXE that resolves `file:///etc/hostname` (or another small, safe file).
Detection is based on the resolved file content showing up in the response
body — NOT on the parser accepting the doctype (most parsers do, but they
also disable external entities by default).

To stay safe:
  - The payload uses `file:///etc/hostname` which is a tiny constant string,
    not sensitive.
  - We avoid sending `file:///etc/passwd` (large, may be logged).
  - All payloads are attempted via a short timeout.
  - We only run on POST/PUT endpoints whose path matches XML-shape heuristic.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, XXE
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Endpoints likely to accept XML: known XML endpoints in common stacks.
_XML_PATH_HINTS = re.compile(
    r"(/xxe|/xml|/api/xml|/soap|/wsdl|/feed|/rss|"
    r"/api/v[12]/.*xml|/rest/.*xml|"
    r"/api/users|/" + "/register" + ")",
    re.IGNORECASE,
)

_BENIGN_PAYLOAD = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE probe [\n'
    '  <!ENTITY xxe SYSTEM "file:///etc/hostname">\n'
    ']>\n'
    "<probe>&xxe;</probe>\n"
)
_PLAIN_PAYLOAD = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<probe>plain</probe>\n"
)


@register
class XXEDetector(Detector):
    name = "XML External Entities (XXE)"
    category = XXE

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        method = (endpoint.method or "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            return []
        path = (urlparse(endpoint.url).path or "").lower()
        if not _XML_PATH_HINTS.search(path):
            return []
        # Cheap pre-check: send the plain payload first; if the response
        # looks like XML reflection, the endpoint actually parses XML.
        plain = self._send(endpoint, _PLAIN_PAYLOAD)
        if plain is None:
            return []
        plain_body = plain.text or ""
        if "<probe>" not in plain_body and "plain" not in plain_body:
            return []
        # Now the XXE payload. Compare the response: if "plain" is replaced
        # by a hostname-like token, the parser resolved the entity.
        xxe = self._send(endpoint, _BENIGN_PAYLOAD)
        if xxe is None:
            return []
        xxe_body = xxe.text or ""
        if "<probe>" not in xxe_body:
            return []
        # Find what's between <probe> and </probe>.
        m = re.search(r"<probe>(?P<inner>[^<]+)</probe>", xxe_body)
        if not m:
            return []
        inner = m.group("inner").strip()
        if not inner or inner.lower() == "plain":
            return []
        # Heuristic: a hostname is a short token, no slashes, no spaces.
        if "/" in inner or len(inner) > 64 or " " in inner:
            return []
        return [self._finding(
            endpoint,
            method=method,
            confidence=0.85,
            description=(
                "XML parser resolved an external entity: the server read "
                "file:///etc/hostname and echoed its contents inside <probe>. "
                "An attacker can pivot to file:///etc/passwd, SSRF, or "
                "out-of-band exfiltration."
            ),
            evidence=f"hostname={inner!r}",
            remediation=(
                "Disable external-entity / DTD processing in the XML parser "
                "(e.g. libxml_disable_entity_loader, defusedxml, "
                "DocumentBuilderFactory.setFeature(XMLConstants...)) and "
                "validate against an explicit schema."
                ),
                )]

    def _send(self, endpoint: Endpoint, body: str):
        try:
            return self.post(endpoint.url, json_body=None,
                             raise_for_status=False,
                             data=body,
                             headers={"Content-Type": "application/xml"})
        except TypeError:
            # self.post may not accept data=; fall back to fetch(...) if needed.
            return None
        except Exception:
            return None