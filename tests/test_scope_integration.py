"""Integration: crawler obeys Scope (out-of-scope links never fetched)."""
from datetime import timedelta

from src.crawler import Crawler, CrawlConfig
from src.scope import Scope


class FakeSession:
    """Records which URLs were fetched; serves a page linking to an
    out-of-scope host plus an in-scope link."""

    def __init__(self):
        self.hits: list[str] = []

    def get(self, url, **kwargs):
        self.hits.append(url)
        return FakeResponse(url)

    def close(self):
        pass


class FakeResponse:
    def __init__(self, url):
        self.url = url
        self.status_code = 200
        self.headers = {"content-type": "text/html"}
        self.history = []
        # Mirrors requests.Response: elapsed is a timedelta.
        self.elapsed = timedelta(seconds=0)

    @property
    def text(self):
        if "in-scope" in self.url:
            return (
                '<html><body>'
                '<a href="https://example.com/inside">inside</a>'
                '<a href="https://evil.com/steal">steal</a>'
                '<a href="https://cdn.example.net/lib.js">cdn</a>'
                '</body></html>'
            )
        return "<html><body>leaf</body></html>"

    @property
    def content(self):
        return self.text.encode()

    def raise_for_status(self):
        pass


def test_crawler_with_scope_skips_foreign_hosts():
    session = FakeSession()
    cfg = CrawlConfig(max_pages=10, same_host_only=True)
    scope = Scope(
        "https://example.com/",
        allowed_hosts=("example.com",),
        deny_patterns=(r"logout",),
    )
    crawler = Crawler(session=session, config=cfg, scope=scope)
    res = crawler.crawl("https://example.com/in-scope")

    urls = [p.url for p in res.pages]
    # The in-scope link is followed; evil.com and cdn.example.net are not.
    assert "https://example.com/inside" in urls
    assert not any("evil.com" in u for u in urls)
    assert not any("cdn.example.net" in u for u in urls)
    assert not any("evil.com" in h for h in session.hits)
