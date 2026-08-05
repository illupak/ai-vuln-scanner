"""Server-Side Request Forgery (SSRF) detector.

Strategy (safe, non-destructive, loopback-only):
  1. For every URL-shaped parameter (values that look like http://,
     https://, or are simply URLs), the detector injects a LOOPBACK callback
     URL pointing at a token-emitting server.
  2. The detector observes whether the *target endpoint* fetches the
     injected URL by checking the response body for the unique token.

For tests, the "target endpoint" is a local fixture server that genuinely
proxies the injected URL (so the test verifies the detector's logic end
to end). For real-world use, the operator supplies a callback base URL
that only they control (e.g. Burp Collaborator, interact.sh, or a known
internal address they own). NEVER point this at third-party addresses.

We deliberately do NOT try exotic protocols (file://, gopher://) because
those can be destructive on misconfigured backends.
"""
from __future__ import annotations

import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from src.detectors.base import Detector, SSRF
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding

# Parameters that *typically* take URLs.
URL_PARAM_NAMES: tuple[str, ...] = (
    "url", "uri", "src", "href", "redirect", "redirect_uri",
    "callback", "callback_url", "next", "return", "return_url",
    "image_url", "feed", "rss", "fetch", "load",
)

URL_VALUE_RE = re.compile(r"^https?://", re.IGNORECASE)


@register
class SsrfDetector(Detector):
    name = "Server-Side Request Forgery (SSRF)"
    category = SSRF

    # The callback server's base URL. Tests override this to point at a
    # local fixture. In production, point at a controlled callback host.
    callback_base: str = "http://127.0.0.1:9"  # discard port — overridden

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        for param in endpoint.params or self._query_params(endpoint.url):
            if not self._is_url_param(param):
                continue
            token = self._random_token()
            callback_url = f"{self.callback_base.rstrip('/')}/{token}"
            test_url = self._with_param(endpoint.url, param, callback_url)
            resp = self.fetch(test_url, raise_for_status=False, timeout=5)
            if resp is None:
                continue
            # Signal: target fetched our URL AND the response contains the
            # unique token (it pulled the callback and embedded/included it).
            if token in resp.text:
                findings.append(
                    self._finding(
                        endpoint,
                        param=param,
                        confidence=0.85,
                        evidence=self._evidence(resp.text, token),
                        description=(
                            f"Parameter '{param}' was used as a server-side "
                            f"fetch: the target server retrieved our callback "
                            f"URL and embedded the unique token in its "
                            f"response. This is a server-side request forgery."
                        ),
                        raw={"callback_url": callback_url,
                             "token": token,
                             "status": resp.status_code,
                             "length": len(resp.text)},
                    )
                )
        return findings

    # ------------------------------------------------------------------
    @staticmethod
    def _is_url_param(param: str) -> bool:
        p = param.lower()
        return p in URL_PARAM_NAMES or "url" in p or "uri" in p

    @staticmethod
    def _random_token() -> str:
        # 12 hex chars is unique enough for a single-target callback
        # without using crypto (deterministic enough that two test runs
        # would not collide in practice).
        import secrets
        return secrets.token_hex(6)

    @staticmethod
    def _query_params(url: str) -> list[str]:
        return list(parse_qs(urlparse(url).query).keys())

    @staticmethod
    def _with_param(url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        q = parse_qs(parts.query, keep_blank_values=True)
        q[param] = [value]
        return urlunparse(
            (parts.scheme, parts.netloc, parts.path, parts.params,
             urlencode(q, doseq=True), parts.fragment)
        )

    @staticmethod
    def _evidence(body: str, token: str, radius: int = 240) -> str:
        idx = body.find(token)
        if idx < 0:
            return body[:radius].replace("\n", " ")
        start = max(0, idx - radius // 2)
        return body[start:start + radius].replace("\n", " ")


def start_callback_server(host: str = "127.0.0.1", port: int = 0):
    """Spin up a minimal token-callback server used by SSRF tests.

    Returns (base_url, server, received_tokens_list). The list is shared
    between threads — appends are atomic for the common case.
    """
    received: list[str] = []
    seen_tokens: set[str] = set()

    class CallbackHandler(BaseHTTPRequestHandler):
        def _send(self, body: bytes, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a, **k):
            pass

        def do_GET(self) -> None:
            token = urlparse(self.path).path.lstrip("/")
            if token:
                received.append(token)
                seen_tokens.add(token)
            # Echo the token in the body so SSRF detectors can match it.
            self._send(f"SSRF-CALLBACK-TOKEN:{token}".encode())

    srv = HTTPServer((host, port), CallbackHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://{host}:{srv.server_address[1]}"
    return base, srv, received