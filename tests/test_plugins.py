"""Tests for S6.T5 plugin architecture (loader + provider registry)."""
import pytest

from src.ai_providers.base import AIProvider
from src.ai_providers.registry import (
    _PROVIDER_REGISTRY,
    get_provider,
    register_provider,
    registered_providers,
)
from src.config import Settings
from src.plugins import (
    discover_plugin_files,
    load_plugin_file,
    load_plugins,
)


# ---------------------------------------------------------------------------
# provider registry
# ---------------------------------------------------------------------------


def test_register_provider_and_resolve():
    @register_provider
    class FakeProvider(AIProvider):
        name = "fakeprov"

        def __init__(self, settings=None):
            self.settings = settings

        def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
            return "fake"

    try:
        assert "fakeprov" in registered_providers()
        settings = Settings()  # ai_provider must stay a valid built-in name
        provider = get_provider(settings, name="fakeprov")
        assert isinstance(provider, FakeProvider)
    finally:
        _PROVIDER_REGISTRY.pop("fakeprov", None)


def test_register_provider_requires_name():
    with pytest.raises(ValueError, match="non-empty `name`"):

        @register_provider
        class NoName(AIProvider):  # type: ignore[misc]
            name = ""

            def __init__(self, settings=None):
                pass

            def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
                return ""


def test_register_provider_rejects_duplicate():
    @register_provider
    class Dup1(AIProvider):
        name = "dupcheck"

        def __init__(self, settings=None):
            pass

        def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
            return ""

    try:
        with pytest.raises(ValueError, match="already registered"):

            @register_provider
            class Dup2(AIProvider):
                name = "dupcheck"

                def __init__(self, settings=None):
                    pass

                def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
                    return ""
    finally:
        _PROVIDER_REGISTRY.pop("dupcheck", None)


# ---------------------------------------------------------------------------
# plugin loader
# ---------------------------------------------------------------------------


DETECTOR_PLUGIN = '''
"""Plugin detector registered via the standard decorator."""
from src.detectors.base import Detector
from src.detectors.registry import register


@register
class ClickjackingDetector(Detector):
    name = "clickjacking"
    category = "clickjacking"

    def detect(self, response, **kwargs):
        return []
'''

PROVIDER_PLUGIN = '''
"""Plugin AI provider registered via register_provider."""
from src.ai_providers.base import AIProvider
from src.ai_providers.registry import register_provider


@register_provider
class GroqProvider(AIProvider):
    name = "groq"

    def __init__(self, settings=None):
        self.settings = settings

    def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
        return "plugged-in"
'''


def test_discover_plugin_files_skips_private(tmp_path):
    (tmp_path / "my_plugin.py").write_text("x = 1")
    (tmp_path / "_private.py").write_text("x = 1")
    (tmp_path / "__init__.py").write_text("")
    found = discover_plugin_files(tmp_path)
    assert [p.name for p in found] == ["my_plugin.py"]


def test_load_plugin_file_registers_detector(tmp_path):
    from src.detectors.registry import _REGISTRY

    f = tmp_path / "clickjacking_detector.py"
    f.write_text(DETECTOR_PLUGIN)
    result = load_plugin_file(f)
    assert result.loaded
    try:
        assert "clickjacking" in _REGISTRY
    finally:
        _REGISTRY.pop("clickjacking", None)


def test_load_plugin_file_registers_provider(tmp_path):
    f = tmp_path / "groq_provider.py"
    f.write_text(PROVIDER_PLUGIN)
    result = load_plugin_file(f)
    assert result.loaded
    try:
        provider = get_provider(Settings(), name="groq")
        assert provider is not None
        assert provider.complete("hi") == "plugged-in"
    finally:
        _PROVIDER_REGISTRY.pop("groq", None)


def test_load_plugin_file_broken_reports_error(tmp_path):
    f = tmp_path / "broken.py"
    f.write_text("raise SyntaxError('nope')\n")
    result = load_plugin_file(f)
    assert not result.loaded
    assert "nope" in result.error


def test_load_plugins_missing_dir_is_noop(tmp_path):
    assert load_plugins(tmp_path / "does-not-exist") == []


def test_load_plugins_collects_results(tmp_path):
    (tmp_path / "good.py").write_text("VALUE = 1\n")
    (tmp_path / "bad.py").write_text("1/0\n")
    results = load_plugins(tmp_path)
    by_name = {r.name: r for r in results}
    assert by_name["good"].loaded
    assert not by_name["bad"].loaded
