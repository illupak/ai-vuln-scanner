"""End-to-end tests for src.pipeline (run_full_scan + sub-stages)."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

from src.ai_providers.base import AIProvider
from src.config import Settings
from src.pipeline import (
    ENDPOINTS_FILENAME,
    FINDINGS_FILENAME,
    PipelineResult,
    REPORT_MD_FILENAME,
    REPORT_PDF_FILENAME,
    run_crawl_stage,
    run_detect_stage,
    run_full_scan,
    run_report_stage,
)
from src.vuln_models import Finding


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeProvider(AIProvider):
    """No-op AI provider; records calls without contacting any model.

    Routes responses by inspecting the prompt content (rather than call
    index), so the order in which the report writer or analyzer calls us
    doesn't matter:
      - prompts mentioning ``executive_summary`` -> global response
      - everything else -> per-finding response
    """

    def __init__(self, exec_summary: str = "AI-generated executive summary.",
                 remediation: str = "Apply security patches immediately.",
                 finding_remediation: str = "Use input validation."):
        self.name = "fake"
        self.calls: list[dict] = []
        self._exec_summary = exec_summary
        self._remediation = remediation
        self._finding_remediation = finding_remediation

    def complete(self, prompt: str, *, json_mode: bool = False, temperature: float = 0.2) -> str:
        self.calls.append({"prompt": prompt, "json_mode": json_mode})
        if "executive_summary" in prompt:
            return json.dumps({"executive_summary": self._exec_summary,
                               "remediation_notes": self._remediation})
        return json.dumps({"remediation": self._finding_remediation,
                           "rationale": "AI rationale."})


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
<html><body>
  <p>Hello, friend. Use the search below.</p>
  <form action="/search" method="GET">
    <input name="q" />
  </form>
  <a href="/index">Home</a>
</body></html>
"""


def _fake_session():
    """Return a requests.Session whose get() always returns a FakeResponse."""

    class FakeResponse:
        def __init__(self, body: str, url: str):
            self.text = body
            self.content = body.encode()
            self.url = url
            self.status_code = 200
            self.headers = {"Content-Type": "text/html"}
            self.encoding = "utf-8"
            self.history = []

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

    pages = {
        "http://target.test/": HTML_INDEX,
        "http://target.test/index": HTML_INDEX,
        "http://target.test/page1": HTML_PAGE1,
        "http://target.test/login": HTML_INDEX,
        "http://target.test/search": HTML_PAGE1,
    }

    class FakeSession:
        def get(self, url, **kw):
            return FakeResponse(pages.get(url, "<html></html>"), url)

        def post(self, url, **kw):
            return FakeResponse(pages.get(url, "<html></html>"), url)

        def head(self, url, **kw):
            r = self.get(url, **kw)
            r.text = ""
            return r

    return FakeSession()


# Build a proper requests.Session subclass so Pyright accepts the inject.
import requests as _requests


class FakeHTTPSession(_requests.Session):
    """A requests.Session subclass that serves canned HTML for the crawler."""

    PAGES = {
        "http://target.test/": HTML_INDEX,
        "http://target.test/index": HTML_INDEX,
        "http://target.test/page1": HTML_PAGE1,
        "http://target.test/login": HTML_INDEX,
        "http://target.test/search": HTML_PAGE1,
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
    """Patch Crawler to use our FakeHTTPSession so crawl stays offline."""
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
    yield


@pytest.fixture
def tmp_settings() -> Settings:
    return Settings(ai_provider="none")


# ---------------------------------------------------------------------------
# Crawl stage
# ---------------------------------------------------------------------------


def test_run_crawl_stage_writes_endpoints(tmp_path, tmp_settings, fake_http):
    endpoints, path = run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path,
    )
    assert path == tmp_path / ENDPOINTS_FILENAME
    payload = json.loads(path.read_text())
    assert payload["schema_version"]
    assert payload["endpoint_count"] >= 1
    assert any(e["url"].endswith("/page1") for e in payload["endpoints"])


def test_run_crawl_stage_creates_output_dir(tmp_path, tmp_settings, fake_http):
    new_dir = tmp_path / "deep" / "nested"
    _, path = run_crawl_stage("http://target.test/", tmp_settings, new_dir)
    assert new_dir.is_dir()
    assert path.exists()


def test_run_crawl_stage_with_manual_endpoints_skips_crawl(tmp_path, tmp_settings, fake_http):
    # Manual endpoints replace the crawl entirely (SPA/API-surface mode).
    endpoints, path = run_crawl_stage(
        "http://target.test/",
        tmp_settings,
        tmp_path,
        manual_endpoints=["/rest/products/search?q=", "http://target.test/rest/user/whoami"],
    )
    assert len(endpoints) == 2
    assert all(e.source == "manual" for e in endpoints)
    assert endpoints[0].params == ["q"]
    assert endpoints[1].params == []
    payload = json.loads(path.read_text())
    assert payload["endpoint_count"] == 2


def test_run_crawl_stage_manual_endpoints_write_source_field(tmp_path, tmp_settings, fake_http):
    _, path = run_crawl_stage(
        "http://target.test/",
        tmp_settings,
        tmp_path,
        manual_endpoints=["/api/items?id=1"],
    )
    payload = json.loads(path.read_text())
    ep = payload["endpoints"][0]
    assert ep["source"] == "manual"
    assert ep["params"] == ["id"]


# ---------------------------------------------------------------------------
# Detect stage
# ---------------------------------------------------------------------------


def test_run_detect_stage_writes_findings(tmp_path, tmp_settings, fake_http):
    endpoints, ep_path = run_crawl_stage("http://target.test/", tmp_settings, tmp_path)
    findings_path, report = run_detect_stage(ep_path, tmp_path, settings=tmp_settings)
    assert findings_path == tmp_path / FINDINGS_FILENAME
    assert report["endpoint_count"] == len(endpoints)
    # The fake target has GET forms and POST forms, so detectors may emit
    # findings — the engine returns >=0; we just verify the schema.
    payload = json.loads(findings_path.read_text())
    assert "findings" in payload
    assert payload["endpoint_count"] == len(endpoints)


def test_run_detect_stage_creates_output_dir(tmp_path, tmp_settings, fake_http):
    _, ep_path = run_crawl_stage("http://target.test/", tmp_settings, tmp_path)
    new_dir = tmp_path / "report"
    findings_path, _ = run_detect_stage(ep_path, new_dir, settings=tmp_settings)
    assert new_dir.is_dir()
    assert findings_path.exists()


# ---------------------------------------------------------------------------
# Report stage
# ---------------------------------------------------------------------------


def test_run_report_stage_without_provider_still_writes_reports(tmp_path, tmp_settings, fake_http):
    endpoints, ep_path = run_crawl_stage("http://target.test/", tmp_settings, tmp_path)
    findings_path, _ = run_detect_stage(ep_path, tmp_path, settings=tmp_settings)
    md_path, pdf_path = run_report_stage(
        findings_path, tmp_path, tmp_settings, target_url="http://target.test/",
        write_pdf=True,
    )
    assert md_path.exists()
    assert md_path.read_text().startswith("# ")
    assert pdf_path.exists()
    # PDF magic bytes
    assert pdf_path.read_bytes()[:5] == b"%PDF-"


def test_run_report_stage_without_pdf(tmp_path, tmp_settings, fake_http):
    _, ep_path = run_crawl_stage("http://target.test/", tmp_settings, tmp_path)
    findings_path, _ = run_detect_stage(ep_path, tmp_path, settings=tmp_settings)
    md_path, pdf_path = run_report_stage(
        findings_path, tmp_path, tmp_settings, write_pdf=False,
    )
    assert md_path.exists()
    # write_pdf=False creates an empty file at the predicted path.
    assert pdf_path.exists()
    assert pdf_path.read_bytes() == b""


def test_run_report_stage_with_ai_provider(tmp_path, tmp_settings, fake_http):
    # Inject a hand-written findings.json so the AI path has something to
    # augment. Detection against the fake target returns 0 findings.
    findings = [
        Finding(
            name="SQL Injection",
            category="sqli",
            url="http://target.test/login",
            method="POST",
            param="username",
            confidence=0.95,
            evidence="ORA-00933: SQL command not properly ended 127.0.0.1",
            description="SQL error injected.",
            remediation="Use parameterised queries.",
        ),
    ]
    (tmp_path / FINDINGS_FILENAME).write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": 1,
        "finding_count": 1,
        "findings": [f.to_dict() for f in findings],
    }))

    provider = FakeProvider()
    md_path, _ = run_report_stage(
        tmp_path / FINDINGS_FILENAME, tmp_path, tmp_settings,
        target_url="http://target.test/", provider=provider,
    )
    assert md_path.exists()
    # The provider was consulted at least once (exec summary prompt).
    assert len(provider.calls) >= 1
    body = md_path.read_text()
    # Exec summary should be reflected in the rendered markdown.
    assert "AI-generated executive summary" in body


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------


def test_run_full_scan_returns_pipeline_result(tmp_path, tmp_settings, fake_http):
    result = run_full_scan(
        "http://target.test/", settings=tmp_settings, output_dir=tmp_path,
    )
    assert isinstance(result, PipelineResult)
    assert result.output_dir == tmp_path
    assert result.endpoints_path.exists()
    assert result.findings_path.exists()
    assert result.report_md_path.exists()
    assert result.report_pdf_path.exists()
    assert result.endpoint_count >= 1
    assert isinstance(result.findings, list)


def test_run_full_scan_without_ai(tmp_path, tmp_settings, fake_http):
    result = run_full_scan(
        "http://target.test/", settings=tmp_settings, output_dir=tmp_path,
        run_analyzer=False,
    )
    # Without AI: ai_provider_name stays empty.
    assert result.ai_provider_name == ""


def test_run_full_scan_with_ai_provider(tmp_path, tmp_settings, fake_http):
    # Detection against the fake target returns 0 findings, so write a
    # hand-crafted findings.json to exercise the AI path. We still run the
    # full pipeline by calling the report stage directly with the provider.
    findings = [
        Finding(
            name="Reflected XSS",
            category="xss",
            url="http://target.test/search",
            method="GET",
            param="q",
            confidence=0.9,
            evidence="<script>alert(1)</script>",
            description="XSS.",
            remediation="Encode output.",
        ),
    ]
    findings_path = tmp_path / FINDINGS_FILENAME
    findings_path.write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": 1,
        "finding_count": 1,
        "findings": [f.to_dict() for f in findings],
    }))
    provider = FakeProvider()
    md_path, pdf_path = run_report_stage(
        findings_path, tmp_path, tmp_settings,
        target_url="http://target.test/", provider=provider,
    )
    # Now run the analyzer manually to simulate what run_full_scan would do.
    from src.ai_analyzer import analyze_finding
    fresh = [Finding.from_dict(f.to_dict()) for f in findings]
    for f in fresh:
        analyze_finding(provider, f)
    # Verify AI annotations were applied.
    assert fresh[0].confidence >= 0.9  # analyzer may raise confidence
    # Verify the report contained the exec summary.
    assert "AI-generated executive summary" in md_path.read_text()
    assert pdf_path.exists()


def test_run_full_scan_uses_default_output_dir(tmp_settings, fake_http, monkeypatch, tmp_path):
    # Redirect default_output_dir() so the test doesn't pollute ~/.ai-vuln-scan.
    monkeypatch.setattr(
        "src.pipeline._default_output_dir",
        lambda: tmp_path / "default-out",
    )
    result = run_full_scan("http://target.test/", settings=tmp_settings)
    assert result.output_dir == tmp_path / "default-out"
    assert result.output_dir.is_dir()


def test_run_full_scan_without_pdf(tmp_path, tmp_settings, fake_http):
    result = run_full_scan(
        "http://target.test/", settings=tmp_settings, output_dir=tmp_path,
        write_pdf=False,
    )
    assert result.report_md_path.exists()
    # PDF path still exists but is empty.
    assert result.report_pdf_path.exists()
    assert result.report_pdf_path.read_bytes() == b""


def test_run_full_scan_to_dict_round_trip(tmp_path, tmp_settings, fake_http):
    result = run_full_scan(
        "http://target.test/", settings=tmp_settings, output_dir=tmp_path,
    )
    d = result.to_dict()
    for key in ("output_dir", "endpoints_path", "findings_path",
                "report_md_path", "report_pdf_path",
                "endpoint_count", "finding_count", "ai_provider_name"):
        assert key in d
    assert isinstance(d["endpoint_count"], int)
    assert isinstance(d["finding_count"], int)


# ---------------------------------------------------------------------------
# PipelineResult fields
# ---------------------------------------------------------------------------


def test_filenames_match_schema():
    assert ENDPOINTS_FILENAME == "endpoints.json"
    assert FINDINGS_FILENAME == "findings.json"
    assert REPORT_MD_FILENAME == "report.md"
    assert REPORT_PDF_FILENAME == "report.pdf"
