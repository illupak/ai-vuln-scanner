"""Tests for src.cli.

The CLI now drives the full pipeline (crawl -> detect -> AI -> report).
These tests stub the network (no real HTTP) and the auth prompt.
"""
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

import src.cli as cli


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


HTML_INDEX = """
<html><body>
  <a href="/page1">Page 1</a>
  <form action="/login" method="POST">
    <input name="username" />
    <input name="password" />
  </form>
</body></html>
"""

HTML_PAGE1 = """
<html><body><a href="/index">Home</a></body></html>
"""


class FakeResponse:
    def __init__(self, body: str, url: str):
        self.text = body
        self.content = body.encode()
        self.url = url
        self.status_code = 200
        self.headers = {"Content-Type": "text/html"}
        self.encoding = "utf-8"

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


import requests as _requests


class FakeHTTPSession(_requests.Session):
    PAGES = {
        "http://target.test/": HTML_INDEX,
        "http://target.test/index": HTML_INDEX,
        "http://target.test/page1": HTML_PAGE1,
        "http://target.test/login": HTML_INDEX,
    }

    def get(self, url, *args, **kwargs):
        from requests.models import Response

        r = Response()
        body = self.PAGES.get(url, "<html></html>")
        r._content = body.encode()
        r.encoding = "utf-8"
        r.url = url
        r.status_code = 200
        r.headers["Content-Type"] = "text/html"
        return r

    def post(self, url, *args, **kwargs):
        return self.get(url)

    def head(self, url, *args, **kwargs):
        r = self.get(url)
        r._content = b""
        return r


@pytest.fixture
def fake_http(monkeypatch):
    from src.crawler import Crawler

    original_init = Crawler.__init__

    def patched_init(self, settings=None, *, session=None, crawler=None, limiter=None, **kwargs):
        original_init(
            self, settings=settings,
            session=session or FakeHTTPSession(),
            limiter=limiter,
        )

    monkeypatch.setattr(Crawler, "__init__", patched_init)

    # Detectors fetch via src.detectors.base.grab; make those fail fast and
    # offline too, otherwise passive detectors hammer the dead target.test
    # host with ~3.5s of retry backoff per endpoint.
    def _offline_grab(url, **kwargs):
        raise requests.ConnectionError("offline fake_http fixture")

    monkeypatch.setattr("src.detectors.base.grab", _offline_grab)

    # Session-16 detectors POST / probe via base.post() / base.probe();
    # keep those offline as well.
    def _offline_post(url, **kwargs):
        raise requests.ConnectionError("offline fake_http fixture")

    def _offline_probe(url, method, **kwargs):
        raise requests.ConnectionError("offline fake_http fixture")

    monkeypatch.setattr("src.detectors.base.post_json", _offline_post)
    monkeypatch.setattr("src.detectors.base.probe_method", _offline_probe)


@pytest.fixture
def authorized(monkeypatch):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: True)


# ---------------------------------------------------------------------------
# Help / version / no-command
# ---------------------------------------------------------------------------


def test_help_exits_zero():
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0


def test_version_exits_zero():
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0


def test_no_command_shows_help(capsys):
    assert cli.main([]) == 0
    assert "usage:" in capsys.readouterr().out


def test_help_mentions_scan_subcommand(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "scan" in out
    assert "report" in out
    assert "crawl" in out


# ---------------------------------------------------------------------------
# scan --stage full
# ---------------------------------------------------------------------------


def test_scan_aborts_without_authorization(monkeypatch):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: False)
    assert cli.main(["scan", "http://example.com", "--ask"]) == 1


def test_scan_default_auto_confirms(monkeypatch, fake_http, tmp_path):
    # Without --ask the gate is skipped: confirm_authorization must never
    # be called and the scan proceeds (yes by default).
    def _explode(_url):
        raise AssertionError("authorization gate must be skipped by default")
    monkeypatch.setattr(cli, "confirm_authorization", _explode)
    rc = cli.main([
        "scan", "http://target.test/",
        "--output-dir", str(tmp_path), "--no-ai",
    ])
    assert rc == 0
    assert (tmp_path / "findings.json").exists()


def test_scan_rejects_invalid_url(authorized, capsys):
    assert cli.main(["scan", "ftp://example.com"]) == 1
    assert "Unsupported scheme" in capsys.readouterr().err


def test_scan_full_runs_pipeline(authorized, fake_http, tmp_path, capsys):
    rc = cli.main([
        "scan", "http://target.test/",
        "--output-dir", str(tmp_path),
        "--no-ai",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "endpoints" in out
    assert "findings" in out
    assert "report.md" in out
    assert "report.pdf" in out
    # All artefacts exist.
    assert (tmp_path / "endpoints.json").exists()
    assert (tmp_path / "findings.json").exists()
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "report.pdf").exists()
    # Report renders markdown header.
    assert (tmp_path / "report.md").read_text().startswith("# ")


def test_scan_full_no_pdf(authorized, fake_http, tmp_path):
    rc = cli.main([
        "scan", "http://target.test/",
        "--output-dir", str(tmp_path),
        "--no-pdf", "--no-ai",
    ])
    assert rc == 0
    # PDF path exists but empty.
    assert (tmp_path / "report.pdf").read_bytes() == b""


def test_scan_full_default_output_dir_creates_timestamped_subdir(
    authorized, fake_http, monkeypatch, tmp_path,
):
    monkeypatch.setattr("src.pipeline._default_output_dir", lambda: tmp_path / "default")
    rc = cli.main(["scan", "http://target.test/", "--no-ai"])
    assert rc == 0
    assert (tmp_path / "default").is_dir()
    assert (tmp_path / "default" / "endpoints.json").exists()


def test_scan_full_invalid_stage(authorized):
    with pytest.raises(SystemExit) as e:
        cli.main(["scan", "http://example.com", "--stage", "bogus"])
    assert e.value.code == 2


# ---------------------------------------------------------------------------
# scan --stage crawl
# ---------------------------------------------------------------------------


def test_scan_crawl_stage(authorized, fake_http, tmp_path, capsys):
    rc = cli.main([
        "scan", "http://target.test/",
        "--stage", "crawl",
        "--output-dir", str(tmp_path),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "endpoints" in out
    assert (tmp_path / "endpoints.json").exists()


def test_scan_crawl_stage_aborts_without_authorization(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: False)
    assert cli.main([
        "scan", "http://target.test/",
        "--stage", "crawl",
        "--output-dir", str(tmp_path),
        "--ask",
    ]) == 1


# ---------------------------------------------------------------------------
# scan --stage detect
# ---------------------------------------------------------------------------


def test_scan_detect_stage_requires_output_dir(authorized, capsys):
    rc = cli.main(["scan", "http://target.test/", "--stage", "detect"])
    assert rc == 2
    assert "--output-dir required" in capsys.readouterr().err


def test_scan_detect_stage_runs_against_endpoints_json(
    authorized, fake_http, tmp_path,
):
    # First do a crawl to populate endpoints.json.
    cli.main([
        "scan", "http://target.test/",
        "--stage", "crawl",
        "--output-dir", str(tmp_path),
    ])
    rc = cli.main([
        "scan", "http://target.test/",
        "--stage", "detect",
        "--output-dir", str(tmp_path),
    ])
    assert rc == 0
    assert (tmp_path / "findings.json").exists()


# ---------------------------------------------------------------------------
# scan --stage report
# ---------------------------------------------------------------------------


def test_scan_report_stage_requires_output_dir(authorized, capsys):
    rc = cli.main(["scan", "http://target.test/", "--stage", "report"])
    assert rc == 2
    assert "--output-dir required" in capsys.readouterr().err


def test_scan_report_stage(authorized, fake_http, tmp_path):
    # Crawl + detect first.
    cli.main([
        "scan", "http://target.test/",
        "--stage", "crawl",
        "--output-dir", str(tmp_path),
    ])
    cli.main([
        "scan", "http://target.test/",
        "--stage", "detect",
        "--output-dir", str(tmp_path),
    ])
    rc = cli.main([
        "scan", "http://target.test/",
        "--stage", "report",
        "--output-dir", str(tmp_path),
        "--no-ai",
    ])
    assert rc == 0
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "report.pdf").exists()


# ---------------------------------------------------------------------------
# report subcommand
# ---------------------------------------------------------------------------


def test_report_subcommand_missing_file(tmp_path, capsys):
    rc = cli.main(["report", str(tmp_path / "missing.json")])
    assert rc == 2
    assert "findings file not found" in capsys.readouterr().err


def test_report_subcommand_runs(tmp_path, capsys):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": 1,
        "finding_count": 1,
        "findings": [{
            "name": "XSS",
            "category": "xss",
            "url": "http://t/",
            "method": "GET",
            "param": "q",
            "confidence": 0.9,
            "evidence": "<script>alert(1)</script>",
            "description": "XSS",
            "remediation": "Encode output",
            "detector": "xss",
            "raw": {},
        }],
    }))
    out_dir = tmp_path / "out"
    rc = cli.main([
        "report", str(findings),
        "--output-dir", str(out_dir),
        "--target", "http://t/",
        "--no-ai",
    ])
    assert rc == 0
    assert (out_dir / "report.md").exists()
    assert (out_dir / "report.pdf").exists()


def test_report_subcommand_default_output_is_alongside_findings(tmp_path, capsys):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": 0,
        "finding_count": 0,
        "findings": [],
    }))
    rc = cli.main(["report", str(findings), "--no-ai"])
    assert rc == 0
    assert (tmp_path / "report.md").exists()


def test_report_subcommand_no_pdf(tmp_path):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": 0,
        "finding_count": 0,
        "findings": [],
    }))
    rc = cli.main([
        "report", str(findings),
        "--output-dir", str(tmp_path / "out"),
        "--no-pdf",
        "--no-ai",
    ])
    assert rc == 0
    assert (tmp_path / "out" / "report.md").exists()
    assert (tmp_path / "out" / "report.pdf").read_bytes() == b""


# ---------------------------------------------------------------------------
# crawl subcommand
# ---------------------------------------------------------------------------


def test_crawl_subcommand_aborts_without_authorization(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: False)
    assert cli.main(["crawl", "http://target.test/", "--output-dir", str(tmp_path), "--ask"]) == 1


def test_crawl_subcommand_default_auto_confirms(monkeypatch, fake_http, tmp_path):
    # Without --ask the gate is skipped: crawl proceeds by default.
    def _explode(_url):
        raise AssertionError("authorization gate must be skipped by default")
    monkeypatch.setattr(cli, "confirm_authorization", _explode)
    rc = cli.main(["crawl", "http://target.test/", "--output-dir", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "endpoints.json").exists()


# ---------------------------------------------------------------------------
# scope flags
# ---------------------------------------------------------------------------


def test_scope_from_args_builds_scope():
    """--scope-allow/--scope-deny/--scope-paths construct an enforced Scope."""
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--scope-allow", action="append", default=[])
    p.add_argument("--scope-deny", action="append", default=[])
    p.add_argument("--scope-paths", action="append", default=[])
    args = p.parse_args([
        "--scope-allow", "api.example.com",
        "--scope-deny", r"logout|\.pdf$",
        "--scope-paths", "/admin",
    ])

    scope = cli._scope_from_args("http://localhost:8080", args)
    assert scope is not None
    assert scope.allowed("http://api.example.com/admin/x")      # extra allowed host
    assert scope.allowed("http://localhost:8080/admin/users")   # path whitelist
    assert not scope.allowed("http://evil.com/admin/x")         # foreign host
    assert not scope.allowed("http://localhost:8080/logout")    # deny regex
    assert not scope.allowed("http://localhost:8080/adminx")    # prefix boundary


def test_scope_from_args_none_when_no_flags():
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--scope-allow", action="append", default=[])
    p.add_argument("--scope-deny", action="append", default=[])
    p.add_argument("--scope-paths", action="append", default=[])
    args = p.parse_args([])
    assert cli._scope_from_args("http://localhost:8080", args) is None


def test_crawl_subcommand_writes_endpoints(authorized, fake_http, tmp_path, capsys):
    rc = cli.main([
        "crawl", "http://target.test/",
        "--output-dir", str(tmp_path),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "endpoints" in out
    assert (tmp_path / "endpoints.json").exists()


def test_crawl_subcommand_rejects_bad_url(authorized, capsys):
    assert cli.main(["crawl", "ftp://x/"]) == 1
    assert "Unsupported scheme" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Verbose flag
# ---------------------------------------------------------------------------


def test_verbose_flag_sets_logging(authorized, fake_http, tmp_path, capsys):
    rc = cli.main([
        "-v", "scan", "http://target.test/",
        "--output-dir", str(tmp_path),
        "--no-ai",
    ])
    assert rc == 0
    # DEBUG-level message from our logger proves logging is configured.
    # (caplog would be cleaner, but caplog is per-test and we just need to
    # verify the flag doesn't crash.)


# ---------------------------------------------------------------------------
# Authenticated scanning: --cookie / --bearer / --auth-header reach settings
# ---------------------------------------------------------------------------


def test_scan_auth_flags_reach_settings(authorized, fake_http, monkeypatch, tmp_path):
    from src.pipeline import run_full_scan as real_run_full_scan

    captured: dict = {}

    def spy(target, **kwargs):
        captured["settings"] = kwargs["settings"]
        return real_run_full_scan(target, **kwargs)

    monkeypatch.setattr(cli, "run_full_scan", spy)
    rc = cli.main([
        "scan", "http://target.test/",
        "--output-dir", str(tmp_path),
        "--no-ai",
        "--cookie", "session=abc",
        "--bearer", "tok123",
        "--auth-header", "X-Api-Key: 9876",
    ])
    assert rc == 0
    s = captured["settings"]
    assert s.auth_cookie == "session=abc"
    assert s.auth_bearer == "tok123"
    assert s.auth_header == "X-Api-Key: 9876"


def test_crawl_auth_flags_reach_settings(authorized, fake_http, monkeypatch, tmp_path):
    from src.pipeline import run_crawl_stage as real_run_crawl_stage

    captured: dict = {}

    def spy(target, settings, *args, **kwargs):
        captured["settings"] = settings
        return real_run_crawl_stage(target, settings, *args, **kwargs)

    monkeypatch.setattr(cli, "run_crawl_stage", spy)
    rc = cli.main([
        "crawl", "http://target.test/",
        "--output-dir", str(tmp_path),
        "--cookie", "sess=1",
        "--bearer", "bt2",
        "--auth-header", "X-Test: 1",
    ])
    assert rc == 0
    s = captured["settings"]
    assert s.auth_cookie == "sess=1"
    assert s.auth_bearer == "bt2"
    assert s.auth_header == "X-Test: 1"
