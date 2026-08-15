"""Tests for scan cache + offline replay (T6.6)."""
import json

import pytest
import requests

from src.cache import CacheMissError, ScanCache, ScanKey
from src.config import Settings
from src.models import DiscoverySource, Endpoint
from src.orchestrator import load_endpoints
from src.pipeline import (
    ENDPOINTS_FILENAME,
    FINDINGS_FILENAME,
    run_crawl_stage,
    run_detect_stage,
    run_full_scan,
)
from src.vuln_models import Finding

from tests.test_pipeline import FakeHTTPSession


@pytest.fixture
def tmp_settings() -> Settings:
    return Settings(ai_provider="none")


@pytest.fixture
def fake_http(monkeypatch):
    """Patch Crawler to use the fake session so crawl stays offline."""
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


# ---------------------------------------------------------------------------
# ScanKey
# ---------------------------------------------------------------------------


def test_scan_key_digest_is_deterministic():
    k1 = ScanKey("http://target.test/", use_ffuf=True)
    k2 = ScanKey("http://target.test", use_ffuf=True)  # trailing slash normalised
    assert k1.digest() == k2.digest()
    assert len(k1.digest()) == 32


def test_scan_key_digest_distinguishes_inputs():
    base = ScanKey("http://target.test/", use_ffuf=True)
    assert base.digest() != ScanKey("http://other.test/", use_ffuf=True).digest()
    assert base.digest() != ScanKey("http://target.test/", use_ffuf=False).digest()
    scoped = ScanKey("http://target.test/", use_ffuf=True,
                     scope_allow=("target.test",), scope_deny=("logout",))
    assert scoped.digest() != base.digest()


# ---------------------------------------------------------------------------
# ScanCache store
# ---------------------------------------------------------------------------


def _sample_endpoint(url="http://target.test/login") -> Endpoint:
    return Endpoint(
        url=url,
        method="POST",
        source=DiscoverySource.CRAWLER,
        depth=1,
        params=["user"],
        status_code=200,
    )


def _sample_finding(count: int = 8) -> Finding:
    return Finding(
        name="Cross-Site Scripting (XSS)",
        category="xss",
        url="http://target.test/login",
        method="POST",
        param="user",
        severity=6.5,
        confidence=0.9,
        evidence=f"<script>alert({count})</script>",
    )


def test_cache_save_load_roundtrip(tmp_path):
    cache = ScanCache(tmp_path)
    key = ScanKey("http://target.test/", use_ffuf=True)
    cache.save(key, [_sample_endpoint()], [_sample_finding()])

    assert cache.has(key) is True
    assert cache.has_endpoints(key) is True
    assert cache.has(ScanKey("http://missing.test/")) is False

    assert cache.load_endpoints(key) == [_sample_endpoint().to_dict()]

    finds = cache.load_findings(key)
    assert finds is not None
    assert len(finds) == 1
    assert finds[0].category == "xss"
    assert finds[0].confidence == 0.9
    assert finds[0].severity == 6.5

    meta = cache.meta(key)
    assert meta is not None
    assert meta["schema_version"] == 1
    assert meta["endpoint_count"] == 1
    assert meta["finding_count"] == 1
    assert meta["use_ffuf"] is True


def test_cache_load_endpoints_returns_list_of_dicts(tmp_path):
    cache = ScanCache(tmp_path)
    cache.save(ScanKey("http://t.test/"), [_sample_endpoint()], [])
    loaded = cache.load_endpoints(ScanKey("http://t.test/"))
    assert isinstance(loaded, list)
    assert isinstance(loaded[0], dict)


def test_cache_can_be_reloaded_by_orchestrator(tmp_path):
    """Cached endpoints file must be loadable by load_endpoints (wrapped format)."""
    cache = ScanCache(tmp_path)
    key = ScanKey("http://target.test/")
    cache.save(key, [_sample_endpoint()], [])
    eps = load_endpoints(cache.endpoints_path(key))
    assert eps[0].url == "http://target.test/login"
    assert eps[0].method == "POST"


def test_cache_miss_returns_none(tmp_path):
    cache = ScanCache(tmp_path)
    assert cache.load_endpoints(ScanKey("http://none.test/")) is None
    assert cache.load_findings(ScanKey("http://none.test/")) is None
    assert cache.meta(ScanKey("http://none.test/")) is None
    assert cache.has(ScanKey("http://none.test/")) is False


def test_cache_clear(tmp_path):
    cache = ScanCache(tmp_path)
    cache.save(ScanKey("http://a.test/"), [_sample_endpoint()], [])
    cache.save(ScanKey("http://b.test/"), [_sample_endpoint()], [])
    assert cache.clear() == 2
    assert cache.has(ScanKey("http://a.test/")) is False


def test_save_accepts_plain_dict_endpoints(tmp_path):
    cache = ScanCache(tmp_path)
    cache.save(ScanKey("http://d.test/"), [_sample_endpoint().to_dict()], [])
    assert cache.load_endpoints(ScanKey("http://d.test/")) == [_sample_endpoint().to_dict()]


# ---------------------------------------------------------------------------
# Crawl stage: cache writes + offline replay
# ---------------------------------------------------------------------------


def _warm_cache(root, key: ScanKey) -> ScanCache:
    cache = ScanCache(root)
    cache.save(
        key,
        [_sample_endpoint(), _sample_endpoint("http://target.test/a")],
        [_sample_finding()],
    )
    return cache


def test_online_crawl_writes_cache(tmp_path, tmp_settings, fake_http):
    cache_dir = tmp_path / "cache"
    run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path / "out",
        use_cache=True, cache_dir=cache_dir,
    )
    cache = ScanCache(cache_dir)
    key = ScanKey("http://target.test/")
    assert cache.has_endpoints(key) is True
    assert cache.endpoints_path(key).is_file()


def test_offline_crawl_replays_cached_endpoints(tmp_path, tmp_settings):
    key = ScanKey("http://target.test/")
    _warm_cache(tmp_path / "cache", key)
    endpoints, path = run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path / "out",
        offline=True, use_cache=True, cache_dir=tmp_path / "cache",
    )
    assert path == tmp_path / "out" / ENDPOINTS_FILENAME
    assert path.exists()
    assert endpoints[0].url == "http://target.test/login"


def test_offline_crawl_cache_miss_raises(tmp_path, tmp_settings):
    with pytest.raises(CacheMissError):
        run_crawl_stage(
            "http://never-seen.test/", tmp_settings, tmp_path / "out",
            offline=True, cache_dir=tmp_path / "cache",
        )


def test_offline_crawl_makes_no_network_calls(tmp_path, tmp_settings, monkeypatch):
    key = ScanKey("http://target.test/")
    _warm_cache(tmp_path / "cache", key)
    import src.orchestrator as orch

    def boom(*a, **k):
        raise AssertionError("crawl called in offline mode")

    monkeypatch.setattr(orch, "CrawlOrchestrator", boom)
    endpoints, _ = run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path / "out",
        offline=True, cache_dir=tmp_path / "cache",
    )
    assert len(endpoints) >= 1


def test_online_crawl_without_cache_does_not_write(tmp_path, tmp_settings, fake_http):
    run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path / "out",
        use_cache=False,
    )
    assert not (tmp_path / "cache").exists()


# ---------------------------------------------------------------------------
# Detect stage: cache writes + offline replay
# ---------------------------------------------------------------------------


def test_offline_detect_replays_findings(tmp_path, tmp_settings):
    key = ScanKey("http://target.test/")
    _warm_cache(tmp_path / "cache", key)
    findings_path, report = run_detect_stage(
        tmp_path / "out" / ENDPOINTS_FILENAME,
        tmp_path / "out",
        settings=tmp_settings,
        offline=True, cache_dir=tmp_path / "cache",
        target_url="http://target.test/",
    )
    assert findings_path == tmp_path / "out" / FINDINGS_FILENAME
    assert report["finding_count"] == 1
    assert report["endpoint_count"] == 2
    payload = json.loads(findings_path.read_text())
    assert len(payload["findings"]) == 1


def test_offline_detect_requires_target_url(tmp_path, tmp_settings):
    key = ScanKey("http://target.test/")
    _warm_cache(tmp_path / "cache", key)
    with pytest.raises(CacheMissError):
        run_detect_stage(
            tmp_path / "out" / ENDPOINTS_FILENAME,
            tmp_path / "out",
            settings=tmp_settings,
            offline=True, cache_dir=tmp_path / "cache",
            target_url=None,
        )


def test_online_detect_writes_findings_to_cache(tmp_path, tmp_settings, fake_http):
    key = ScanKey("http://target.test/")
    cache_dir = tmp_path / "cache"
    endpoints, ep_path = run_crawl_stage(
        "http://target.test/", tmp_settings, tmp_path / "out",
        use_cache=True, cache_dir=cache_dir,
    )
    run_detect_stage(
        ep_path, tmp_path / "out", settings=tmp_settings,
        use_cache=True, cache_dir=cache_dir,
        target_url="http://target.test/",
    )
    cache = ScanCache(cache_dir)
    assert cache.has(key) is True  # both endpoints + findings now cached
    assert cache.findings_path(key).is_file()


# ---------------------------------------------------------------------------
# Full scan offline replay
# ---------------------------------------------------------------------------


def test_run_full_scan_offline_replays(tmp_path, tmp_settings, monkeypatch):
    key = ScanKey("http://target.test/")
    _warm_cache(tmp_path / "cache", key)

    import src.orchestrator as orch
    monkeypatch.setattr(orch, "CrawlOrchestrator", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("network crawl in offline mode")
    ))

    result = run_full_scan(
        "http://target.test/", tmp_settings, output_dir=tmp_path / "out",
        offline=True, use_cache=True, cache_dir=tmp_path / "cache",
        write_pdf=False,
    )
    assert result.endpoint_count == 2
    assert result.finding_count == 1
    assert result.report_md_path.exists()
    # write_pdf=False -> empty touch file
    assert result.report_pdf_path.exists()
    assert result.ai_provider_name == ""


def test_run_full_scan_offline_miss(tmp_path, tmp_settings, monkeypatch):
    monkeypatch.setattr(
        "src.orchestrator.CrawlOrchestrator",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("network crawl in offline mode")),
    )
    with pytest.raises(CacheMissError):
        run_full_scan(
            "http://nope.test/", tmp_settings, output_dir=tmp_path / "out",
            offline=True, cache_dir=tmp_path / "cache",
        )


def test_run_full_scan_online_populates_cache(tmp_path, tmp_settings, fake_http):
    cache_dir = tmp_path / "cache"
    run_full_scan(
        "http://target.test/", tmp_settings, output_dir=tmp_path / "out",
        use_cache=True, cache_dir=cache_dir, write_pdf=False,
    )
    cache = ScanCache(cache_dir)
    key = ScanKey("http://target.test/")
    assert cache.has(key) is True


def test_run_full_scan_without_cache_writes_nothing(tmp_path, tmp_settings, fake_http):
    run_full_scan(
        "http://target.test/", tmp_settings, output_dir=tmp_path / "out",
        use_cache=False, cache_dir=tmp_path / "cache", write_pdf=False,
    )
    assert not (tmp_path / "cache").exists()