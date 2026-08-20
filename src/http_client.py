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

import itertools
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

# Browser-like UAs used for stealth rotation (STEALTH_USER_AGENTS=1).
UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) "
    "Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) "
    "Gecko/20100101 Firefox/127.0",
]

_ua_cycle = itertools.cycle(UA_POOL)


@dataclass
class Response:
    """Normalized response object shared across the stack."""

    status_code: int
    url: str
    headers: dict[str, str]
    text: str
    content: bytes
    # Total request round-trip time in seconds (0.0 when unknown — e.g.
    # hand-built responses in tests). Used by timing-based detectors
    # (time-based blind SQLi) for differential latency analysis.
    elapsed: float = 0.0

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
            elapsed=r.elapsed.total_seconds(),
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
    If ``settings.http_proxy`` is set, all traffic is routed through it.
    """
    settings = settings or load_settings()
    session = requests.Session()
    session.headers.update(
        {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*", "Accept-Language": "en"}
    )
    # Authenticated scanning: cookie / bearer / custom header are attached
    # at the SESSION level so every request path (crawl, probes, wildcard
    # signatures) inherits them. Detector probes that merge their own
    # headers on top can still override on name collision.
    session.headers.update(auth_request_headers(settings))
    session.verify = settings.http_verify_tls
    if settings.http_proxy:
        session.proxies = {"http": settings.http_proxy, "https": settings.http_proxy}
    retry = _retry_on(retry_statuses)
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=20)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def auth_request_headers(settings: Settings | None = None) -> dict[str, str]:
    """Return the headers that authenticate the scan session.

    Empty dict when no auth is configured. Shared by build_session() (which
    applies them to every request) and by the ffuf runner (which flattens
    them into ``-H`` flags) so the same credentials reach every request path.
    """
    settings = settings or load_settings()
    headers: dict[str, str] = {}
    if settings.auth_cookie:
        headers["Cookie"] = settings.auth_cookie
    if settings.auth_bearer:
        headers["Authorization"] = f"Bearer {settings.auth_bearer}"
    if settings.auth_header:
        name, sep, value = settings.auth_header.partition(":")
        if sep and name.strip():
            headers[name.strip()] = value.strip()
    return headers


def pick_user_agent(settings: Settings | None = None) -> str:
    """Rotate to a browser-like UA when stealth is on, else the scanner UA."""
    settings = settings or load_settings()
    if not settings.stealth_user_agents:
        return DEFAULT_USER_AGENT
    return next(_ua_cycle)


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
    # Stealth: rotate the UA per request unless the caller pinned one.
    headers = dict(kwargs.get("headers") or {})
    if "User-Agent" not in headers and settings.stealth_user_agents:
        headers["User-Agent"] = pick_user_agent(settings)
    if headers:
        kwargs["headers"] = headers
    response = session.get(url, **kwargs)
    if raise_for_status:
        response.raise_for_status()
    return Response.from_requests(response)


def post_json(
    url: str,
    json_body: dict | None = None,
    *,
    session: requests.Session | None = None,
    settings: Settings | None = None,
    raise_for_status: bool = True,
    limiter: RateLimiter | None = None,
    **kwargs,
) -> Response:
    """POST a JSON body (or arbitrary `data`) and return a normalized Response.

    Used by detectors that need to talk to login / register / API endpoints.
    Same stealth + limiter semantics as `grab()`.
    """
    settings = settings or load_settings()
    session = session or build_session(settings)
    kwargs.setdefault("timeout", settings.http_timeout)
    if limiter is not None:
        limiter.acquire(host_of(url))
    headers = dict(kwargs.get("headers") or {})
    if "User-Agent" not in headers and settings.stealth_user_agents:
        headers["User-Agent"] = pick_user_agent(settings)
    if json_body is not None and "json" not in kwargs:
        kwargs["json"] = json_body
    if headers:
        kwargs["headers"] = headers
    response = session.post(url, **kwargs)
    if raise_for_status:
        response.raise_for_status()
    return Response.from_requests(response)


def probe_method(
    url: str,
    method: str,
    *,
    session: requests.Session | None = None,
    settings: Settings | None = None,
    limiter: RateLimiter | None = None,
    **kwargs,
) -> Response | None:
    """Issue a single non-GET request (HEAD/POST/PUT/PATCH/DELETE/TRACE/OPTIONS).

    Returns None if the method is unknown / unsupported by the client.
    Used by detectors that need to check enabled HTTP methods.
    """
    method = (method or "").upper()
    if method not in ("HEAD", "POST", "PUT", "PATCH", "DELETE", "TRACE", "OPTIONS"):
        return None
    settings = settings or load_settings()
    session = session or build_session(settings)
    kwargs.setdefault("timeout", settings.http_timeout)
    if limiter is not None:
        limiter.acquire(host_of(url))
    headers = dict(kwargs.get("headers") or {})
    if "User-Agent" not in headers and settings.stealth_user_agents:
        headers["User-Agent"] = pick_user_agent(settings)
    if headers:
        kwargs["headers"] = headers
    try:
        response = session.request(method, url, **kwargs)
    except requests.RequestException:
        return None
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