"""Tests for vulnerability models, detector base, and registry."""
import pytest
import requests

from src.config import Settings
from src.models import Endpoint, DiscoverySource
from src.vuln_models import Finding
from src.detectors import (
    Detector,
    ALL_CATEGORIES,
    register,
    registered_categories,
    get_detector_class,
    build_detectors,
)


class TestFinding:
    def test_round_trip(self):
        f = Finding(
            name="XSS", category="xss", url="http://x/", param="q",
            confidence=0.9, evidence="<script>alert(1)</script>",
        )
        d = f.to_dict()
        assert d["category"] == "xss"
        assert d["confidence"] == 0.9
        assert Finding.from_dict(d) == f

    def test_defaults(self):
        f = Finding(name="X", category="y", url="http://x/")
        assert f.severity == 0.0
        assert f.confidence == 0.0
        assert f.method == "GET"
        assert f.raw == {}


@register
class DummyDetector(Detector):
    name = "Dummy"
    category = "dummy"

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        return [self._finding(endpoint, param="x", confidence=0.5)]


class TestRegistry:
    def test_register_and_lookup(self):
        assert "dummy" in registered_categories()
        assert get_detector_class("dummy") is DummyDetector

    def test_build_detectors_instantiates(self):
        dets = build_detectors(Settings(request_delay=0.0))
        assert isinstance(dets["dummy"], DummyDetector)

    def test_duplicate_category_rejected(self):
        with pytest.raises(ValueError, match="already registered"):

            @register
            class Dup(Detector):
                name = "Dup"
                category = "dummy"

                def scan(self, endpoint):  # pragma: no cover
                    return []

    def test_missing_category_rejected(self):
        with pytest.raises(ValueError, match="category"):

            @register
            class NoCat(Detector):  # pragma: no cover
                name = "NoCat"

                def scan(self, endpoint):  # pragma: no cover
                    return []


class TestDetectorBase:
    def test_dummy_scan_returns_finding(self):
        det = DummyDetector(Settings(request_delay=0.0))
        ep = Endpoint(url="http://x/")
        findings = det.scan(ep)
        assert len(findings) == 1
        f = findings[0]
        assert f.category == "dummy"
        assert f.detector == "DummyDetector"
        assert f.param == "x"

    def test_abstract_cannot_instantiate(self):
        with pytest.raises(TypeError):
            Detector()  # type: ignore[abstract]

    def test_fetch_returns_none_on_refused(self, monkeypatch):
        det = DummyDetector(Settings(request_delay=0.0))

        def boom(*a, **k):
            raise requests.ConnectionError("refused")

        monkeypatch.setattr("src.detectors.base.grab", boom)
        assert det.fetch("http://127.0.0.1:1/") is None

    def test_categories_complete(self):
        assert set(ALL_CATEGORIES) == {
            "xss", "sqli", "idor", "ssrf",
            "misconfig", "sensitive", "crypto", "auth", "outdated",
            # Session 16 expansion.
            "anti_automation", "auth_broken", "data_exposure", "redirect",
            "bac", "component", "xxe", "input_validation", "deserialization",
            "obscurity", "observability", "stored_xss",
            # Session 20 expansion.
            "nosqli",
        }