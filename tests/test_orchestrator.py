"""Tests for crawl orchestration."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from src.config import Settings
from src.orchestrator import CrawlOrchestrator


class SiteHandler(BaseHTTPRequestHandler):
    def _send(self, body: str, code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        p = self.path.split("?")[0]
        if p == "/":
            self._send('<html><title>Home</title><a href="/a">a</a></html>')
        elif p == "/a":
            self._send('<html><title>A</title></html>')
        elif p == "/admin":
            self._send('<html>admin area</html>')
        elif p == "/login":
            self._send('<html>login page</html>')
        else:
            self._send("404", code=404)


@pytest.fixture(scope="module")
def server_url():
    srv = HTTPServer(("127.0.0.1", 0), SiteHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def test_orchestrator_crawl_only(server_url):
    settings = Settings(request_delay=0.0, http_verify_tls=False)
    orch = CrawlOrchestrator(settings)
    endpoints = orch.run(server_url + "/")
    urls = {e.url for e in endpoints}
    assert server_url + "/" in urls
    assert server_url + "/a" in urls
    # ffuf should not have run
    assert all(e.source.value == "crawler" for e in endpoints)


def test_orchestrator_with_ffuf(monkeypatch, server_url, tmp_path):
    """Orchestrator merges ffuf results with crawler endpoints."""
    from src import orchestrator as orch_mod

    def fake_run_ffuf(url, wordlist, options=None, binary="ffuf"):
        from src.ffuf_runner import FfufHit
        return [
            FfufHit(
                url=server_url + "/admin",
                fuzz_value="admin",
                status=200, length=12, words=2, lines=1,
                content_type="text/html",
            ),
            FfufHit(
                url=server_url + "/login",
                fuzz_value="login",
                status=200, length=11, words=2, lines=1,
                content_type="text/html",
            ),
        ]

    monkeypatch.setattr(orch_mod, "run_ffuf", fake_run_ffuf)

    settings = Settings(request_delay=0.0, http_verify_tls=False)
    orch = CrawlOrchestrator(settings)
    endpoints = orch.run(server_url + "/", use_ffuf=True, wordlist="wl")
    urls = {e.url for e in endpoints}
    assert server_url + "/" in urls          # crawler
    assert server_url + "/a" in urls         # crawler
    assert server_url + "/admin" in urls     # ffuf
    assert server_url + "/login" in urls     # ffuf

    ffuf_sources = {e.url for e in endpoints if e.source.value == "ffuf"}
    assert ffuf_sources == {server_url + "/admin", server_url + "/login"}


def test_orchestrator_passes_load_knobs_to_ffuf(monkeypatch, server_url):
    """Settings ffuf_delay_ms/ffuf_threads must reach run_ffuf as options."""
    from src import orchestrator as orch_mod
    captured: dict = {}

    def fake_run_ffuf(url, wordlist, options=None, binary="ffuf"):
        captured["options"] = options
        return []

    monkeypatch.setattr(orch_mod, "run_ffuf", fake_run_ffuf)

    settings = Settings(
        request_delay=0.0, http_verify_tls=False,
        ffuf_delay_ms=75, ffuf_threads=3,
    )
    orch = CrawlOrchestrator(settings)
    orch.run(server_url + "/", use_ffuf=True, wordlist="wl")

    assert captured["options"] is not None
    assert captured["options"].delay_ms == 75
    assert captured["options"].threads == 3
    assert captured["options"].wildcard_filter is True  # from Settings default


def test_save_results(tmp_path):
    from src.models import Endpoint, DiscoverySource

    settings = Settings(request_delay=0.0, http_verify_tls=False)
    orch = CrawlOrchestrator(settings)
    endpoints = [
        Endpoint(url="http://x/", source=DiscoverySource.CRAWLER, depth=0),
        Endpoint(url="http://x/api", source=DiscoverySource.FFUF, depth=1),
    ]
    out = tmp_path / "out.json"
    orch.save_results(endpoints, out)
    data = json.loads(out.read_text())
    assert data["schema_version"] == "1.0"
    assert data["endpoint_count"] == 2
    assert isinstance(data["endpoints"], list)
    assert len(data["endpoints"]) == 2
    assert data["endpoints"][0]["url"] == "http://x/"
    assert data["endpoints"][1]["source"] == "ffuf"


def test_orchestrator_default_discovery_runs_multiple_wordlists(monkeypatch, server_url):
    """Without an explicit wordlist, ffuf runs each bundled SecLists list in
    the discovery set, and hits from each are merged into the endpoints."""
    from src.config import Settings
    from src.orchestrator import CrawlOrchestrator
    from src import orchestrator as orch_mod
    from src.ffuf_runner import FfufHit

    settings = Settings(request_delay=0.0, http_verify_tls=False)
    orch = CrawlOrchestrator(settings)

    calls: list[str] = []

    def fake_run_ffuf(url, wordlist, options=None, binary="ffuf"):
        calls.append(str(wordlist))
        root = url.rstrip("/")
        # Emit one hit whose fuzz_value identifies the wordlist.
        name = str(wordlist).rsplit("/", 1)[-1].split(".")[0]
        return [FfufHit(
            url=f"{root}/{name}", fuzz_value=name, status=200,
            length=10, words=1, lines=1, content_type="text/html",
        )]

    monkeypatch.setattr(orch_mod, "run_ffuf", fake_run_ffuf)

    resolved = orch._resolve_discovery_wordlists(None)
    endpoints = orch.run(server_url + "/", use_ffuf=True)

    # The full discovery set (3 bundled SecLists lists) is attempted.
    assert len(calls) == 3
    assert all(Path(c).name.startswith(("raft-medium", "common-api")) for c in calls)
    # And the endpoints from all three distinct lists were merged in.
    merged_names = {e.url.rsplit("/", 1)[-1] for e in endpoints}
    assert {"raft-medium-directories", "raft-medium-files",
            "common-api-endpoints-mazen160"} <= merged_names