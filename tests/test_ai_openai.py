"""Tests for the OpenAI provider adapter using an injected fake client."""
from types import SimpleNamespace

import pytest

from src.ai_providers.base import ProviderError
from src.ai_providers.openai_provider import OpenAIProvider
from src.config import Settings


def _msg(content: str):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def test_openai_complete_returns_text():
    calls = {}

    class FakeChat:
        @staticmethod
        def create(**kwargs):
            calls.update(kwargs)
            return _msg("hello from model")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeChat.create)))
    p = OpenAIProvider(Settings(), client=client)
    out = p.complete("hi")
    assert out == "hello from model"
    assert calls["model"] == "gpt-4o-mini"
    assert calls["messages"][1]["content"] == "hi"
    assert calls["temperature"] == 0.2


def test_openai_json_mode_and_strips_fence():
    class FakeF:
        def create(self, **kwargs):
            assert kwargs["response_format"] == {"type": "json_object"}
            return _msg("```json\n{\"ok\": true}\n```")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = OpenAIProvider(Settings(openai_api_key="sk-x"), client=client)
    out = p.complete("give json", json_mode=True)
    assert out == '{"ok": true}'


def test_openai_empty_completion_raises():
    class FakeF:
        def create(self, **kwargs):
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = OpenAIProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="empty completion"):
        p.complete("x")


def test_openai_sdk_error_wrapped():
    class FakeF:
        def create(self, **kwargs):
            raise RuntimeError("boom")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=FakeF().create)))
    p = OpenAIProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="boom"):
        p.complete("x")


def test_openai_respects_custom_base_url_and_key():
    """The lazy-built client must use the configured key + base URL."""
    captured = {}

    class FakeHttp:
        def __init__(self, api_key=None, base_url=None):
            captured["api_key"] = api_key
            captured["base_url"] = base_url

    import sys
    import types

    p = OpenAIProvider(Settings(openai_api_key="sk-secret", openai_base_url="http://gateway:8080/v1"))
    mod = types.ModuleType("openai")
    mod.OpenAI = FakeHttp  # type: ignore[attr-defined]
    real = sys.modules.get("openai")
    sys.modules["openai"] = mod
    try:
        client = p._get_client()
        _ = client  # construction is what records config
    finally:
        if real is not None:
            sys.modules["openai"] = real
        else:
            sys.modules.pop("openai", None)
    assert captured["api_key"] == "sk-secret"
    assert captured["base_url"] == "http://gateway:8080/v1"