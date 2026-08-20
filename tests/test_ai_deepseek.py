"""Tests for the DeepSeek provider adapter using an injected fake client."""
from types import SimpleNamespace

import pytest

from src.ai_providers.base import ProviderError
from src.ai_providers.deepseek_provider import DeepSeekProvider
from src.ai_providers.registry import get_provider
from src.config import Settings


def _msg(content: str):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def test_deepseek_complete_returns_text():
    calls = {}

    class FakeChat:
        @staticmethod
        def create(**kwargs):
            calls.update(kwargs)
            return _msg("hello from deepseek")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeChat.create)))
    p = DeepSeekProvider(Settings(), client=client)
    out = p.complete("hi")
    assert out == "hello from deepseek"
    assert calls["model"] == "deepseek-chat"
    assert calls["messages"][1]["content"] == "hi"
    assert calls["temperature"] == 0.2


def test_deepseek_json_mode_and_strips_fence():
    class FakeF:
        def create(self, **kwargs):
            assert kwargs["response_format"] == {"type": "json_object"}
            return _msg("```json\n{\"ok\": true}\n```")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = DeepSeekProvider(Settings(deepseek_api_key="sk-ds"), client=client)
    out = p.complete("give json", json_mode=True)
    assert out == '{"ok": true}'


def test_deepseek_json_mode_retries_without_response_format():
    """deepseek-reasoner / some gateways reject response_format -> plain retry."""
    calls = []

    class FakeF:
        def create(self, **kwargs):
            calls.append(kwargs)
            if "response_format" in kwargs:
                raise RuntimeError("response_format not supported")
            return _msg('{"ok": true}')

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = DeepSeekProvider(Settings(deepseek_api_key="sk-ds"), client=client)
    out = p.complete("give json", json_mode=True)
    assert out == '{"ok": true}'
    assert len(calls) == 2
    assert "response_format" not in calls[1]


def test_deepseek_retry_only_for_response_format_errors():
    """A non-response_format error must not be masked by the retry."""

    class FakeF:
        def create(self, **kwargs):
            raise RuntimeError("rate limited")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = DeepSeekProvider(Settings(deepseek_api_key="sk-ds"), client=client)
    with pytest.raises(ProviderError, match="rate limited"):
        p.complete("x", json_mode=True)


def test_deepseek_empty_completion_raises():
    class FakeF:
        def create(self, **kwargs):
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = DeepSeekProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="empty completion"):
        p.complete("x")


def test_deepseek_sdk_error_wrapped():
    class FakeF:
        def create(self, **kwargs):
            raise RuntimeError("boom")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = DeepSeekProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="boom"):
        p.complete("x")


def test_deepseek_respects_custom_base_url_and_key():
    """The lazy-built client must use the configured key + base URL."""
    captured = {}

    class FakeHttp:
        def __init__(self, api_key=None, base_url=None):
            captured["api_key"] = api_key
            captured["base_url"] = base_url

    import sys
    import types

    p = DeepSeekProvider(
        Settings(
            deepseek_api_key="sk-deep-secret",
            deepseek_base_url="http://gateway:8080/v1",
        )
    )
    mod = types.ModuleType("openai")
    mod.OpenAI = FakeHttp  # type: ignore[attr-defined]
    real = sys.modules.get("openai")
    sys.modules["openai"] = mod
    try:
        _ = p._get_client()
    finally:
        if real is not None:
            sys.modules["openai"] = real
        else:
            sys.modules.pop("openai", None)
    assert captured["api_key"] == "sk-deep-secret"
    assert captured["base_url"] == "http://gateway:8080/v1"


def test_deepseek_default_base_url_when_unset():
    captured = {}

    class FakeHttp:
        def __init__(self, api_key=None, base_url=None):
            captured["base_url"] = base_url

    import sys
    import types

    p = DeepSeekProvider(Settings(deepseek_api_key="sk-x", deepseek_base_url=""))
    mod = types.ModuleType("openai")
    mod.OpenAI = FakeHttp  # type: ignore[attr-defined]
    real = sys.modules.get("openai")
    sys.modules["openai"] = mod
    try:
        _ = p._get_client()
    finally:
        if real is not None:
            sys.modules["openai"] = real
        else:
            sys.modules.pop("openai", None)
    assert captured["base_url"] == "https://api.deepseek.com"


def test_registry_resolves_deepseek_with_key():
    s = Settings(ai_provider="deepseek", deepseek_api_key="sk-ds")
    p = get_provider(s)
    assert p is not None
    assert p.name == "deepseek"


def test_registry_returns_none_without_deepseek_key():
    s = Settings(ai_provider="deepseek", deepseek_api_key="")
    assert get_provider(s) is None


def test_config_accepts_deepseek_provider():
    from src.config import load_settings

    s = load_settings(
        {
            "AI_PROVIDER": "deepseek",
            "DEEPSEEK_API_KEY": "sk-ds",
            "DEEPSEEK_MODEL": "deepseek-chat",
        }
    )
    assert s.ai_provider == "deepseek"
    assert s.deepseek_api_key == "sk-ds"
    assert s.deepseek_model == "deepseek-chat"
    assert s.deepseek_base_url == "https://api.deepseek.com"
