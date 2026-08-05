"""Tests for src.crawler using a local threaded HTTP server.

Routes serve a small same-origin site:
  /            index -> /a, /b, /c, /forms, external, mailto, #frag
  /a           links to /a (self, dedupe)
  /b           links to /b?x=1 (distinct query endpoint)
  /c           links back to /a (cycle)
  /forms       one GET form + one POST form with inputs
  /secret      must be blocked by robots.txt
  /missing     404 (recorded as a page, not an error)
"""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.config import Settings
from src.crawler import CrawlConfig, Crawler


class SiteHandler(BaseHTTPRequestHandler):
    def _send(self, body: str, code=200, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):  # noqa: A002 - silence default logging
        pass

    def do_GET(self):  # noqa: N802
        p = self.path.split("?")[0]
        if p == "/robots.txt":
            self._send("User-agent: *\nDisallow: /secret\n")
        elif p == "/":
            self._send(
                '<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>'
                '<a href="/forms">forms</a><a href="/secret">secret</a>'
                '<a href="https://x.com/x">ext</a><a href="mailto:a@b.c">m</a>'
                '<a href="javascript:void(0)">j</a><a href="#frag">f</a>'
            )
        elif p == "/a":
            self._send('<a href="/a">self</a><a href="/deep">deep</a>')
        elif p == "/b":
            self._send('<a href="/b?x=1">self query</a>')
        elif p == "/c":
            self._send('<a href="/a">cycle</a>')
        elif p == "/forms":
            self._send(
                '<form method="GET" action="/search"><input name="q" type="text"></form>'
                '<form method="POST" action="/login">'
                '<input name="user"><input name="pass" type="password"></form>'
            )
        elif p == "/secret":
            self._send("forbidden area")
        elif p == "/missing":
            self._send("not found", code=404)
        else:
            self._send("404", code=404)


@pytest.fixture(scope="module")
def server_url():
    srv = HTTPServer(("127.0.0.1", 0), SiteHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def _crawler(server_url, **cfg):
    return Crawler(
        settings=Settings(request_delay=0.0, http_verify_tls=False),
        config=CrawlConfig(**cfg),
    )


def _urls(result):
    return {p.url for p in result.pages}


def test_crawl_discovers_same_origin_pages(server_url):
    res = _crawler(server_url, max_depth=1).crawl(server_url + "/")
    got = _urls(res)
    assert server_url + "/" in got
    assert server_url + "/a" in got
    assert server_url + "/b" in got
    assert server_url + "/c" in got
    assert server_url + "/forms" in got


def test_external_and_nonhttp_never_fetched(server_url):
    res = _crawler(server_url, max_depth=1).crawl(server_url + "/")
    assert all("/x.com" not in u for u in _urls(res))


def test_depth_controls_deep_pages(server_url):
    shallow = _crawler(server_url, max_depth=1).crawl(server_url + "/")
    deep = _crawler(server_url, max_depth=2).crawl(server_url + "/")
    assert server_url + "/deep" not in _urls(shallow)
    assert server_url + "/deep" in _urls(deep)


def test_crawl_terminates_on_cycles(server_url):
    res = _crawler(server_url, max_depth=5).crawl(server_url + "/")
    assert len(res.pages) < 50  # /a <-> /c cycles must not hang


def test_query_variant_is_distinct_endpoint(server_url):
    res = _crawler(server_url, max_depth=2).crawl(server_url + "/")
    urls = _urls(res)
    assert server_url + "/b?x=1" in urls


def test_robots_forbidden_path_excluded(server_url):
    res = _crawler(server_url, max_depth=3, respect_robots=True).crawl(server_url + "/")
    assert all("/secret" not in p.url for p in res.pages)


def test_robots_can_be_disabled(server_url):
    res = _crawler(server_url, max_depth=3, respect_robots=False).crawl(server_url + "/")
    assert any("/secret" in p.url for p in res.pages)


def test_forms_parsed(server_url):
    res = _crawler(server_url, max_depth=1).crawl(server_url + "/forms")
    page = next(p for p in res.pages if "/forms" in p.url)
    assert len(page.forms) == 2
    get_form = next(f for f in page.forms if f["method"] == "GET")
    assert get_form["action"] == server_url + "/search"
    assert get_form["inputs"] == [{"name": "q", "type": "text"}]
    post_form = next(f for f in page.forms if f["method"] == "POST")
    assert post_form["action"] == server_url + "/login"
    assert {"user", "pass"} == {i["name"] for i in post_form["inputs"]}


def test_404_recorded_as_page(server_url):
    res = _crawler(server_url, max_depth=0).crawl(server_url + "/missing")
    assert len(res.pages) == 1
    assert res.pages[0].status_code == 404


def test_connection_refused_recorded_as_error():
    # 127.0.0.1:1 — nothing listens there, connection refused immediately
    c = Crawler(
        settings=Settings(request_delay=0.0, http_verify_tls=False),
        config=CrawlConfig(max_depth=0, respect_robots=False),
    )
    res = c.crawl("http://127.0.0.1:1/x")
    assert res.pages == []
    assert res.errors, "expected errors to be recorded"


def test_start_page_reports_out_of_scope_links(server_url):
    res = _crawler(server_url, max_depth=1).crawl(server_url + "/")
    home = next(p for p in res.pages if p.url == server_url + "/")
    assert server_url + "/a" in home.links
    assert "https://x.com/x" in home.links
    assert "mailto:a@b.c" in home.links