"""Crawl orchestration: combine crawler + ffuf + results storage."""
from __future__ import annotations

import json
import logging
from pathlib import Path

from src.config import Settings
from src.crawler import Crawler, CrawlConfig
from src.ffuf_runner import run_ffuf, FfufOptions, hits_to_urls, resolve_wordlist, auth_extra_args
from src.http_client import default_limiter
from src.models import Endpoint, DiscoverySource
from src.rate_limit import RateLimiter
from src.scope import Scope

ENDPOINTS_SCHEMA_VERSION = "1.0"

log = logging.getLogger(__name__)


def load_endpoints(path: str | Path) -> list[Endpoint]:
    """Load endpoints from a JSON file produced by `save_results`.

    Accepts both the wrapped format `{endpoints: [...]}` (current) and the
    legacy bare-list format `[...]` (pre-T3.6) so old test fixtures still
    load.
    """
    raw = json.loads(Path(path).read_text())
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and "endpoints" in raw:
        items = raw["endpoints"]
    else:
        raise ValueError(f"unrecognized endpoint file shape: {path}")
    return [Endpoint.from_dict(item) for item in items]

class CrawlOrchestrator:
    def __init__(self, settings: Settings, *, limiter: RateLimiter | None = None, scope: Scope | None = None):
        self.settings = settings
        # Default limiter from settings.request_delay (tokens/sec).
        # Callers can override with a custom RateLimiter (e.g. for tests).
        self.limiter = limiter if limiter is not None else default_limiter(settings)
        self.scope = scope
        self.crawler = Crawler(settings=settings, limiter=self.limiter, scope=self.scope)
        
    def run(self, url: str, use_ffuf: bool = False, wordlist: str | None = None) -> list[Endpoint]:
        """Run full discovery: crawler followed by optional ffuf."""
        log.info("starting crawl: %s", url)
        crawl_res = self.crawler.crawl(url)
        
        endpoints: dict[str, Endpoint] = {}
        
        # 1. Map crawler pages to endpoints
        for p in crawl_res.pages:
            ep = Endpoint(
                url=p.url,
                method="GET",
                source=DiscoverySource.CRAWLER,
                depth=p.depth,
                forms=p.forms,
                status_code=p.status_code
            )
            endpoints[p.url] = ep
            
        # 2. Optional ffuf discovery across one or more wordlists.
        #    - explicit --wordlist  -> single list (backwards compatible)
        #    - otherwise            -> the SecLists discovery set from settings
        if use_ffuf:
            wordlists = self._resolve_discovery_wordlists(wordlist)
            for wl in wordlists:
                try:
                    log.info("starting ffuf: %s with %s", url, wl)
                    hits = run_ffuf(
                        url, wl, binary=self.settings.ffuf_path,
                        options=FfufOptions(
                            threads=self.settings.ffuf_threads,
                            delay_ms=self.settings.ffuf_delay_ms,
                            wildcard_filter=self.settings.ffuf_wildcard_filter,
                            # Authenticated scans: send cookie/bearer/custom
                            # header on discovery too ([] when no auth set).
                            extra_args=auth_extra_args(self.settings),
                        ),
                    )
                    for h in hits:
                        if h.url not in endpoints:
                            endpoints[h.url] = Endpoint(
                                url=h.url,
                                method="GET",
                                source=DiscoverySource.FFUF,
                                status_code=h.status,
                                content_type=h.content_type,
                            )
                except Exception as e:
                    log.error("ffuf failed (%s): %s", wl, e)
                    continue
                    
        return list(endpoints.values())

    def _resolve_discovery_wordlists(
        self, wordlist: str | None
    ) -> list[Path]:
        """Resolve ffuf wordlists to concrete paths.

        Single explicit wordlist wins; otherwise the discovery set from
        Settings.ffuf_wordlists (bundled SecLists dirs + files + api).
        """
        names = (
            [wordlist]
            if wordlist
            else list(self.settings.ffuf_wordlists)
        )
        resolved: list[Path] = []
        seen: set[Path] = set()
        for name in names:
            try:
                p = resolve_wordlist(name)
            except Exception:
                # Fall back to the configured single wordlist, then bundled.
                p = resolve_wordlist(None, default=self.settings.ffuf_wordlist)
            if p not in seen:
                seen.add(p)
                resolved.append(p)
        return resolved

    def save_results(self, endpoints: list[Endpoint], out_path: str | Path):
        """Save endpoints to JSON wrapped with a schema_version header."""
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": ENDPOINTS_SCHEMA_VERSION,
            "endpoint_count": len(endpoints),
            "endpoints": [e.to_dict() for e in endpoints],
        }
        with open(p, "w") as f:
            json.dump(payload, f, indent=2)
        log.info("saved %d endpoints to %s", len(endpoints), out_path)

    def load_results(self, in_path: str | Path) -> list[Endpoint]:
        """Load endpoints previously saved by `save_results`."""
        return load_endpoints(in_path)
