"""Tests for the AI provider protocol and factory."""
import pytest

from src.ai_providers.base import AIProvider, ProviderError
from src.ai_providers.registry import get_provider
from src.config import Settings


def test_provider_is_abstract():
    """The protocol can't be instantiated directly."""
    with pytest.raises(TypeError):
        AIProvider()  # type: ignore[abstract]


def test_factory_none_when_provider_none():
    """'none' provider yields None (degraded mode)."""
    s = Settings(ai_provider="none", openai_api_key="sk-test")
    assert get_provider(s) is None


def test_factory_none_when_openai_key_missing():
    """OpenAI without a key yields None, not a crash."""
    s = Settings(ai_provider="openai", openai_api_key="")
    assert get_provider(s) is None


def test_factory_none_when_anthropic_key_missing():
    """Anthropic without a key yields None, not a crash."""
    s = Settings(ai_provider="anthropic", anthropic_api_key="")
    assert get_provider(s) is None


def test_factory_ollama_needs_no_key():
    """Ollama is local — factory must not require an API key.

    Instance assertion moves to test_ai_ollama.py (T4.4) once the adapter
    exists; here we only verify the factory's decision surface.
    """
    s = Settings(ai_provider="ollama")
    # Should return a provider (not None) despite having no key.
    # No API-key check means it must not raise ProviderError.
    assert get_provider(s) is not None


def test_factory_unknown_provider_raises():
    """Unknown provider names raise a clear ProviderError."""
    s = Settings(ai_provider="none")
    with pytest.raises(ProviderError, match="Unknown AI provider 'gemini'"):
        get_provider(s, name="gemini")
