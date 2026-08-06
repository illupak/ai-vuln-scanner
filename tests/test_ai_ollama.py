"""Tests for the Ollama provider adapter (no SDK install required)."""
from unittest.mock import MagicMock

import pytest

from src.ai_providers.base import ProviderError
from src.ai_providers.ollama_provider import OllamaProvider
from src.config import Settings


def _ok(content: str):
    return {"message": {"content": content}}


def _client(content: str = "hello from llama", model_json=True):
    """Build a fake httpx-like client that always returns a successful response."""
    client = MagicMock()
    client.post.return_value.json.return_value = _ok(content) if model_json else {"no_message_here": True}
    client.post.return_value.raise_for_status.return_value = None
    return client


def test_ollama_complete_returns_text():
    client = _client()
    p = OllamaProvider(Settings(), http_client=client)
    out = p.complete("hi")
    assert out == "hello from llama"
    args, kwargs = client.post.call_args
    assert args[0].endswith("/api/chat")
    assert kwargs["json"]["model"] == "llama3.2"
    assert kwargs["json"]["messages"][-1]["content"] == "hi"
    assert kwargs["json"]["stream"] is False


def test_ollama_uses_custom_base_url_and_model():
    client = _client()
    p = OllamaProvider(
        Settings(ollama_base_url="http://gpu-host:11434", ollama_model="qwen2.5:7b"),
        http_client=client,
    )
    p.complete("hi")
    args, _ = client.post.call_args
    assert args[0] == "http://gpu-host:11434/api/chat"
    assert client.post.call_args.kwargs["json"]["model"] == "qwen2.5:7b"


def test_ollama_json_mode_adds_format_field():
    client = _client()
    p = OllamaProvider(Settings(), http_client=client)
    p.complete("hi", json_mode=True)
    payload = client.post.call_args.kwargs["json"]
    assert payload["format"] == "json"


def test_ollama_strips_code_fence():
    client = _client(content="```json\n{\"ok\":true}\n```")
    p = OllamaProvider(Settings(), http_client=client)
    assert p.complete("hi") == '{"ok":true}'


def test_ollama_empty_completion_raises():
    client = _client(content="")
    p = OllamaProvider(Settings(), http_client=client)
    with pytest.raises(ProviderError, match="empty completion"):
        p.complete("x")


def test_ollama_unexpected_shape_raises():
    client = _client(model_json=False)
    p = OllamaProvider(Settings(), http_client=client)
    with pytest.raises(ProviderError, match="Unexpected Ollama"):
        p.complete("x")


def test_ollama_http_error_wrapped():
    client = MagicMock()
    client.post.return_value.raise_for_status.side_effect = RuntimeError("conn refused")
    p = OllamaProvider(Settings(), http_client=client)
    with pytest.raises(ProviderError, match="conn refused"):
        p.complete("x")


def test_ollama_uses_requests_session_when_injected():
    sess = MagicMock()
    sess.post.return_value.json.return_value = _ok("via session")
    sess.post.return_value.raise_for_status.return_value = None
    p = OllamaProvider(Settings(), session=sess)
    assert p.complete("hi") == "via session"
    args, kwargs = sess.post.call_args
    assert args[0].endswith("/api/chat")
    assert kwargs["timeout"] == 60


def test_ollama_factory_round_trip():
    """End-to-end: registry returns an OllamaProvider when provider=ollama."""
    from src.ai_providers.registry import get_provider

    s = Settings(ai_provider="ollama")
    provider = get_provider(s)
    assert provider is not None
    assert provider.name == "ollama"