"""HTTP client wrapper around requests.

Provides a pre-configured requests.Session/Adapter with:
  - custom User-Agent
  - timeout
  - TLS verification toggle (for lab targets with self-signed certs)
  - HTTP retries (urllib3 Retry)
  - sensible size caps for responses (avoid memory blowups on huge pages)

Delegates to the standard `requests` library, which the rest of the stack
relies on.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from src.config import Settings, load_settings
from src.rate_limit import RateLimiter, host_of

DEFAULT_USER_AGENT = (
    "AI-VulnScanner/0.1 (+https://example.invalid/research) "
    "security-testing-research"
)


@dataclass
class Response:
    """Normalized response object shared across the stack."""

    status_code: int
    url: str
    headers: dict[str, str]
    text: str
    content: bytes

    @staticmethod
    def from_requests(r: requests.Response, max_text_len: int = 512_000) -> "Response":
        text = r.text
        if len(text) > max_text_len:
            text = text[:max_text_len] + "\n...[truncated]..."
        return Response(
            status_code=r.status_code,
            url=r.url,
            headers=dict(r.headers),
            text=text,
            content=r.content,
        )

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400


def _retry_on(statuses: tuple[int, ...]) -> Retry:
    # 500 is intentionally NOT in the retry list. SQLi detection wants to
    # see the 500 response body, not have urllib3 burn three attempts.
    return Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=0.5,
        status_forcelist=statuses,
        allowed_methods=frozenset(["GET", "POST"]),
        respect_retry_after_header=True,
    )


def build_session(settings: Settings | None = None,
                  retry_statuses: tuple[int, ...] = (429, 502, 503, 504)) -> requests.Session:
    """Build a requests.Session configured from (load_settings if None).

    retry_statuses lets callers (e.g. SQLi) opt out of 500 retries.
    """
    settings = settings or load_settings()
    session = requests.Session()
    session.headers.update(
        {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*", "Accept-Language": "en"}
    )
    session.verify = settings.http_verify_tls
    retry = _retry_on(retry_statuses)
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=20)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def grab(
    url: str,
    session: requests.Session | None = None,
    settings: Settings | None = None,
    raise_for_status: bool = True,
    limiter: RateLimiter | None = None,
    **kwargs,
) -> Response:
    """Fetch a URL and return a normalized Response.

    When raise_for_status is True (default), raises requests.HTTPError on
    4xx/5xx so callers can fall through cleanly. Detectors that *want* to
    see error pages (e.g. SQLi, where 500 + DB error body is the signal)
    pass raise_for_status=False.

    If `limiter` is provided, the request is gated by the per-host
    token-bucket before being issued. This is the S6 polite-crawl path.
    """
    settings = settings or load_settings()
    session = session or build_session(settings)
    kwargs.setdefault("timeout", settings.http_timeout)
    if limiter is not None:
        limiter.acquire(host_of(url))
    response = session.get(url, **kwargs)
    if raise_for_status:
        response.raise_for_status()
    return Response.from_requests(response)


def get_with_delay(
    url: str,
    session: requests.Session | None = None,
    settings: Settings | None = None,
    limiter: RateLimiter | None = None,
    **kwargs,
) -> Response:
    """grab() plus a small politeness delay before the request.

    If `limiter` is provided it gates the request AND overrides the flat
    `request_delay` (token-bucket is more accurate than a flat sleep).
    """
    settings = settings or load_settings()
    if limiter is None and settings.request_delay > 0:
        time.sleep(settings.request_delay)
    return grab(url, session=session, settings=settings, limiter=limiter, **kwargs)


def default_limiter(settings: Settings | None = None) -> RateLimiter:
    """Build a RateLimiter from Settings.request_delay (tokens/sec)."""
    settings = settings or load_settings()
    # request_delay is a flat wait; convert to rate (req/sec).
    rate = 1.0 / settings.request_delay if settings.request_delay > 0 else 0.0
    return RateLimiter(rate=rate)


def absolute_url(base: str, reference: str) -> str:
    """Resolve a possibly-relative link/href against a base URL."""
    return urljoin(base, reference)