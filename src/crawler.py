"""Web crawler: breadth-first discovery of same-origin endpoints.

Built on the shared http_client (requests + retries + normalized Response).
Discovers pages via <a href>, <form action>, <iframe src>, <area href>;
parses forms into structured input lists; respects robots.txt Disallow rules
(simple prefix matching); dedupes and caps depth/page count.

SPA support: for HTML pages, same-origin <script src> bundles are fetched and
scanned for "/api/..." and "/rest/..." path literals, which become discovered
links. This is what surfaces the real API surface of client-side-routed apps
(Juice Shop, React/Angular SPAs) whose HTML never links to their endpoints.

The crawler only ever follows links within the target's origin (same
host:port), which keeps scans scoped. Out-of-scope links are reported on the
page's `links` list but never fetched.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from src.config import Settings, load_settings
from src.http_client import Response, build_session, grab
from src.rate_limit import RateLimiter
from src.scope import Scope

log = logging.getLogger(__name__)

# Path literals found in SPA JS bundles: /api/... and /rest/...
# The lookahead requires a string terminator (quote/space/punct) so template
# literals like `/rest/user/${id}` and mid-identifier matches are rejected.
# `{` is a terminator too: it closes a JS template-literal placeholder, so
# `/rest/products/search?q=${e}` matches as `/rest/products/search?q=$`
# (the `$` is stripped in post-processing).
JS_API_PATH_RE = re.compile(r"""/?(?:api|rest)/[A-Za-z0-9_\-./?&=%~$]+(?=["'\s,;)\]}{])""")


@dataclass
class CrawlConfig:
    max_depth: int = 2
    max_pages: int = 50
    respect_robots: bool = True
    same_host_only: bool = True
    # SPA support: fetch same-origin <script> bundles and extract /api + /rest paths.
    extract_js_api_paths: bool = True
    max_js_bundles: int = 5


@dataclass
class CrawledPage:
    url: str
    status_code: int
    title: str
    links: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    depth: int = 0

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "title": self.title,
            "links": self.links,
            "forms": self.forms,
            "depth": self.depth,
        }


@dataclass
class CrawlResult:
    start_url: str
    pages: list[CrawledPage] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def urls(self) -> list[str]:
        """Every unique URL seen (fetched or discovered), in crawl order."""
        seen: set[str] = set()
        out: list[str] = []
        for p in self.pages:
            for u in [p.url, *p.links]:
                if u not in seen:
                    seen.add(u)
                    out.append(u)
        return out

    def to_dict(self) -> dict:
        return {
            "start_url": self.start_url,
            "pages": [p.to_dict() for p in self.pages],
            "errors": self.errors,
        }


def _dedupe_key(url: str) -> str:
    """Fingerprint for dedupe: scheme+host+port+path+query, fragment dropped."""
    p = urlparse(url)
    query = f"?{p.query}" if p.query else ""
    return f"{p.scheme.lower()}://{p.netloc}{p.path or '/'}{query}"


class Crawler:
    def __init__(
        self,
        session: requests.Session | None = None,
        settings: Settings | None = None,
        config: CrawlConfig | None = None,
        limiter: RateLimiter | None = None,
        scope: Scope | None = None,
    ) -> None:
        self._settings = settings or load_settings()
        self._session = session or build_session(self._settings)
        self._config = config or CrawlConfig()
        self._limiter = limiter
        self._scope = scope
        self._errors: list[str] = []
        self._disallowed_prefixes: list[str] = []
        self._robots_fetched = False
        self._fetched_bundles: set[str] = set()
        self._origin_netloc = ""
        self._origin_scheme = ""

    # ------------------------------------------------------------------ API
    def crawl(self, start_url: str) -> CrawlResult:
        start = urlparse(start_url)
        self._origin_netloc = start.netloc or ""
        self._origin_scheme = start.scheme or "http"

        result = CrawlResult(start_url=start_url)
        visited: set[str] = set()
        queue: list[tuple[str, int]] = [(start_url, 0)]

        while queue and len(result.pages) < self._config.max_pages:
            url, depth = queue.pop(0)
            key = _dedupe_key(url)
            if key in visited:
                continue
            visited.add(key)
            if not self._is_allowed(url):
                continue

            resp = self.fetch(url)
            if resp is None:
                continue
            page = self._page_from_response(resp, depth, url)
            result.pages.append(page)

            if depth >= self._config.max_depth or not self._is_html(resp):
                continue
            for link in page.links:
                lk = _dedupe_key(link)
                if lk not in visited and self._in_scope(link) and self._is_allowed(link):
                    queue.append((link, depth + 1))
            for form in page.forms:
                action = form.get("action") or ""
                if not action:
                    continue
                ak = _dedupe_key(action)
                if ak not in visited and self._in_scope(action) and self._is_allowed(action):
                    queue.append((action, depth + 1))

        result.errors = list(self._errors)
        return result

    def fetch(self, url: str) -> Response | None:
        """GET a URL; return the normalized Response even on HTTP errors.
        Returns None and records a message on network-level failures."""
        try:
            return grab(
                url, session=self._session, settings=self._settings,
                limiter=self._limiter,
            )
        except requests.HTTPError as exc:
            if exc.response is not None:
                return Response.from_requests(exc.response)
            return None
        except requests.RequestException as exc:
            msg = f"{url}: {exc.__class__.__name__}: {exc}"
            self._errors.append(msg)
            log.warning("fetch failed: %s", msg)
            return None

    # ------------------------------------------------------------- internals
    def _page_from_response(self, resp: Response, depth: int, requested: str) -> CrawledPage:
        title, links, forms = "", [], []
        if self._is_html(resp) and resp.text:
            soup = BeautifulSoup(resp.text, "html.parser")
            if soup.title and soup.title.string:
                title = soup.title.string.strip()
            base = resp.url or requested
            links = self._parse_links(soup, base)
            if self._config.extract_js_api_paths:
                links.extend(self._js_api_links(soup, base))
            forms = self._parse_forms(soup, base)
        return CrawledPage(
            url=resp.url or requested,
            status_code=resp.status_code,
            title=title,
            links=links,
            forms=forms,
            depth=depth,
        )

    @staticmethod
    def _parse_links(soup: BeautifulSoup, base: str) -> list[str]:
        out: list[str] = []
        for tag in soup.find_all(["a", "area", "iframe"]):
            raw = str(tag.get("href") or tag.get("src") or "").strip()
            if raw:
                out.append(urljoin(base, raw))
        return out

    def _js_api_links(self, soup: BeautifulSoup, base: str) -> list[str]:
        """Fetch same-origin <script> bundles and extract /api + /rest paths.

        SPA apps (Angular/React) put their whole API surface in JS bundles the
        HTML never links to; without this, crawls of such targets find only
        the shell page. Bundle fetches are cached per-crawl and capped.
        """
        out: list[str] = []
        seen: set[str] = set()
        for tag in soup.find_all("script"):
            raw = str(tag.get("src") or "").strip()
            if not raw:
                continue
            bundle = urljoin(base, raw)
            if not self._in_scope(bundle) or bundle in self._fetched_bundles:
                continue
            self._fetched_bundles.add(bundle)
            if len(self._fetched_bundles) > self._config.max_js_bundles:
                continue
            resp = self.fetch(bundle)
            if resp is None or resp.status_code != 200 or not resp.text:
                continue
            for path in self._extract_api_paths(resp.text):
                full = urljoin(base, path)
                if full not in seen:
                    seen.add(full)
                    out.append(full)
        if out:
            log.info("js bundle extraction: %d api paths", len(out))
        return out

    @staticmethod
    def _extract_api_paths(js_text: str) -> list[str]:
        """Pull /api/... and /rest/... path literals out of JS source."""
        out: list[str] = []
        for m in JS_API_PATH_RE.finditer(js_text):
            raw = m.group(0).rstrip()
            # Template-literal placeholders leave a dangling `$` (e.g.
            # `/rest/user/${id}` -> `/rest/user/$`); strip it and the
            # slash that preceded it.
            had_placeholder = raw.endswith("$")
            path = raw.rstrip("$")
            if had_placeholder:
                path = path.rstrip("/")
            if not path.startswith("/"):
                path = "/" + path
            if not path.startswith(("/api/", "/rest/")):
                continue
            out.append(path)
        # Keep first-seen order, drop duplicates (identical literals repeat a lot).
        return list(dict.fromkeys(out))

    @staticmethod
    def _parse_forms(soup: BeautifulSoup, base: str) -> list[dict]:
        out: list[dict] = []
        for form in soup.find_all("form"):
            raw_action = str(form.get("action") or "").strip()
            method = str(form.get("method") or "GET").upper()
            inputs = [
                {
                    "name": str(i.get("name") or ""),
                    "type": str(i.get("type") or "text").lower(),
                }
                for i in form.find_all(["input", "textarea", "select"])
                if i.get("name")
            ]
            out.append(
                {
                    "action": urljoin(base, raw_action) if raw_action else "",
                    "method": method,
                    "inputs": inputs,
                }
            )
        return out

    def _in_scope(self, url: str) -> bool:
        if self._scope is not None:
            return self._scope.allowed(url)
        p = urlparse(url)
        if p.scheme not in {"http", "https"}:
            return False
        if not p.netloc:
            return False
        if self._config.same_host_only and p.netloc != self._origin_netloc:
            return False
        return True

    def _is_allowed(self, url: str) -> bool:
        """robots.txt gate (unless disabled)."""
        if not self._config.respect_robots:
            return True
        self._fetch_robots()
        path = urlparse(url).path or "/"
        return not any(path.startswith(prefix) for prefix in self._disallowed_prefixes)

    def _fetch_robots(self) -> None:
        if self._robots_fetched:
            return
        self._robots_fetched = True
        robots_url = f"{self._origin_scheme}://{self._origin_netloc}/robots.txt"
        try:
            resp = self.fetch(robots_url)
        except requests.RequestException:
            return
        if resp is None or resp.status_code != 200:
            return
        prefixes: list[str] = []
        for line in resp.text.splitlines():
            line = line.strip()
            key, _, value = line.partition(":")
            if key.lower() == "disallow":
                prefix = value.strip()
                if prefix and prefix != "/":
                    prefixes.append(prefix)
        self._disallowed_prefixes = prefixes
        log.info("robots.txt: %d disallowed prefixes", len(prefixes))

    @staticmethod
    def _is_html(resp: Response) -> bool:
        ctype = (resp.headers.get("Content-Type") or "").lower()
        return "html" in ctype or resp.text.startswith("<!doctype") or resp.text.startswith("<html")