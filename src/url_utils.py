"""URL validation/normalization and the ownership confirmation gate.

Every scan must pass an explicit authorization confirmation before it starts.
This is a safety/ethics gate: the tool is for authorized testing only.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}


class UrlError(ValueError):
    """Invalid or unsupported target URL."""


def parse_and_normalize(raw: str) -> str:
    """Validate a target URL and return a normalized canonical form.

    Rules:
      - must be absolute (have a scheme://host)
      - scheme must be http/https
      - host must be present and non-localhost is allowed for research
      - normalize scheme/host case, drop default port, strip trailing junk
    """
    if not raw or not raw.strip():
        raise UrlError("Empty URL provided")

    url = raw.strip()
    # Infer https:// when no scheme is given (common user convenience)
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UrlError(
            f"Unsupported scheme '{parsed.scheme or '(none)'}'. Use http:// or https://"
        )
    if not parsed.hostname:
        raise UrlError(f"No host present in URL '{raw}'")

    host = parsed.hostname
    scheme = parsed.scheme.lower()

    # Reject obvious invalid hostnames / unresolvable-looking ones
    if " " in host:
        raise UrlError(f"Host contains spaces: '{host}'")

    def _is_ip(h: str) -> bool:
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            return False

    if _is_ip(host) and ipaddress.ip_address(host).is_multicast:
        raise UrlError(f"Refusing multicast host '{host}'")

    # Canonical form: scheme://host[:port]/path
    netloc = parsed.netloc
    netloc = netloc.rstrip("/")
    # Rebuild cleanly
    port = ""
    if parsed.port and ((scheme == "http" and parsed.port != 80) or (scheme == "https" and parsed.port != 443)):
        port = f":{parsed.port}"
    path = parsed.path or "/"
    return f"{scheme}://{host}{port}{path}"


def confirm_authorization(
    url: str, confirm: Callable[[str], bool] | None = None
) -> bool:
    """Blocking authorization gate.

    Returns True only if the user explicitly confirms authorization to test
    this target. Aborts (returns False) on anything but an explicit 'y'/'yes'.
    `confirm` is an injectable prompt function (for tests); default reads stdin.
    """
    if confirm is None:
        confirm = _stdin_confirm
    prompt = (
        f"\n[SECURITY] You are about to scan: {url}\n"
        f"Confirm you are authorized to test this target. Type 'yes' to proceed: "
    )
    return confirm(prompt)


def _stdin_confirm(prompt: str) -> bool:
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        return False
    return ans in {"y", "yes"}