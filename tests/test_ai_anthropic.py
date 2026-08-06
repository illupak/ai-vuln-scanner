"""Tests for the Anthropic provider adapter using an injected fake client."""
from types import SimpleNamespace

import pytest

from src.ai_providers.anthropic_provider import AnthropicProvider
from src.ai_providers.base import ProviderError
from src.config import Settings


def _resp(*texts: str):
    blocks = [SimpleNamespace(type="text", text=t) for t in texts]
    return SimpleNamespace(content=blocks)


def test_anthropic_complete_returns_joined_text():
    calls = {}

    class FakeMessages:
        @staticmethod
        def create(**kwargs):
            calls.update(kwargs)
            return _resp("hello", " world")

    client = SimpleNamespace(messages=SimpleNamespace(create=FakeMessages.create))
    p = AnthropicProvider(Settings(), client=client)
    out = p.complete("hi")
    assert out == "hello world"
    assert calls["model"] == "claude-sonnet-4-5"
    assert calls["messages"] == [{"role": "user", "content": "hi"}]
    assert calls["max_tokens"] == 4096


def test_anthropic_json_mode_uses_prompt_instruction():
    class FakeMessages:
        @staticmethod
        def create(**kwargs):
            return _resp('{"ok": true}')

    client = SimpleNamespace(messages=SimpleNamespace(create=FakeMessages.create))
    p = AnthropicProvider(Settings(), client=client)
    out = p.complete("give json", json_mode=True)
    assert out == '{"ok": true}'


def test_anthropic_empty_completion_raises():
    class FakeMessages:
        @staticmethod
        def create(**kwargs):
            return _resp()  # no text blocks

    client = SimpleNamespace(messages=SimpleNamespace(create=FakeMessages.create))
    p = AnthropicProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="empty completion"):
        p.complete("x")


def test_anthropic_sdk_error_wrapped():
    class FakeMessages:
        @staticmethod
        def create(**kwargs):
            raise RuntimeError("down")

    client = SimpleNamespace(messages=SimpleNamespace(create=FakeMessages.create))
    p = AnthropicProvider(Settings(), client=client)
    with pytest.raises(ProviderError, match="down"):
        p.complete("x")


def test_anthropic_respects_custom_base_url_and_key():
    captured = {}

    class FakeAnthropic:
        def __init__(self, api_key=None, base_url=None):
            captured["api_key"] = api_key
            captured["base_url"] = base_url
            self.messages = SimpleNamespace(create=lambda **kw: _resp("ok"))

    import sys
    import types

    p = AnthropicProvider(
        Settings(anthropic_api_key="sk-ant-secret", anthropic_base_url="http://gateway:8080")
    )
    mod = types.ModuleType("anthropic")
    mod.Anthropic = FakeAnthropic  # type: ignore[attr-defined]
    real = sys.modules.get("anthropic")
    sys.modules["anthropic"] = mod
    try:
        client = p._get_client()
        assert client.messages.create()  # smoke: constructible
    finally:
        if real is not None:
            sys.modules["anthropic"] = real
        else:
            sys.modules.pop("anthropic", None)
    assert captured["api_key"] == "sk-ant-secret"
    assert captured["base_url"] == "http://gateway:8080"