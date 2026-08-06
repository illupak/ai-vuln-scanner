"""Scope enforcement: confine every crawl/detect request to authorized surfaces.

A :class:`Scope` is built from the target URL plus optional allow/deny
lists and answers one question: is this URL safe to fetch?

Rules (first match wins):
  1. URL must parse and have a scheme + host.
  2. Scheme must be in ``allowed_schemes`` (default http/https).
  3. Host must match ``allowed_hosts`` (substring) **or** the target origin.
  4. URL must NOT match any deny regex (substring).
  5. Path must match ``allowed_paths`` prefix list **or** be on the target.

The target origin is always implicitly allowed (the user authorized it).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlparse

from src.url_utils import parse_and_normalize

DEFAULT_SCHEMES = ("http", "https")


@dataclass
class Scope:
    target_url: str
    allowed_hosts: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    deny_patterns: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = DEFAULT_SCHEMES

    # Cached target origin (scheme://host[:port]).
    _target_origin: str = field(init=False, repr=False)
    _deny_re: tuple[re.Pattern[str], ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._target_origin = _origin_of(self.target_url)
        # Pre-compile deny patterns so cheap hits cost one regex search.
        self._deny_re = tuple(re.compile(p) for p in self.deny_patterns)

    # ------------------------------------------------------------------ API
    def allowed(self, url: str) -> bool:
        """Return True iff `url` is allowed to be fetched under this scope."""
        try:
            parsed = urlparse(url)
        except Exception:
            return False
        if not parsed.scheme or not parsed.hostname:
            return False
        if parsed.scheme not in self.allowed_schemes:
            return False

        host = parsed.hostname.lower()
        target_netloc = _netloc_of(self._target_origin)

        # 1. Host check: normalized netloc (host:port, default port stripped)
        #    must match the target, or match an allowed hostname subnet.
        netloc = _netloc_of(url)
        host_ok = netloc == target_netloc or any(
            h.lower() in host for h in self.allowed_hosts
        )
        if not host_ok:
            return False

        # 2. Path check.
        path = parsed.path or "/"
        if self.allowed_paths and not _path_matches(path, self.allowed_paths):
            return False

        # 3. Deny check (last so we don't blow time on logging on obvious junk).
        if self._deny_re and any(rx.search(url) for rx in self._deny_re):
            return False

        return True

    def filter(self, urls: Iterable[str]) -> list[str]:
        return [u for u in urls if self.allowed(u)]

    def explain(self, url: str) -> str:
        """Human-readable reason why a URL was rejected (or 'allowed')."""
        if self.allowed(url):
            return "allowed"
        parsed = urlparse(url)
        if not parsed.scheme:
            return "missing scheme"
        if parsed.scheme not in self.allowed_schemes:
            return f"scheme {parsed.scheme!r} not allowed"
        if not parsed.hostname:
            return "missing host"
        if _netloc_of(url) != _netloc_of(self._target_origin):
            if not any(h.lower() in (parsed.hostname or "").lower() for h in self.allowed_hosts):
                return "host not in allowed hosts"
        if self.allowed_paths and not _path_matches(parsed.path or "/", self.allowed_paths):
            return f"path {parsed.path!r} not under any allowed prefix"
        if self._deny_re:
            for rx in self._deny_re:
                if rx.search(url):
                    return f"matched deny pattern {rx.pattern!r}"
        return "rejected"


# ----------------------------------------------------------------------- utils


def _origin_of(url: str) -> str:
    """Return scheme://host[:port] of `url`, even if `url` is unparseable."""
    try:
        normalized = parse_and_normalize(url)
    except Exception:
        return url
    p = urlparse(normalized)
    return f"{p.scheme}://{p.netloc}"


def _netloc_of(url: str) -> str:
    """Lowercase host[:port] with the scheme's default port stripped."""
    p = urlparse(url)
    default = 443 if p.scheme == "https" else 80 if p.scheme == "http" else None
    port = ""
    if p.port and p.port != default:
        port = f":{p.port}"
    return f"{(p.hostname or '').lower()}{port}"


def _path_matches(path: str, prefixes: tuple[str, ...]) -> bool:
    """True if `path` is exactly a prefix or is under it at a / boundary."""
    for p in prefixes:
        p = p.rstrip("/") or "/"
        if path == p:
            return True
        if path.startswith(p + "/"):
            return True
    return False
