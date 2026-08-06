"""Provider factory: build the right AIProvider from settings.

Returns ``None`` (not a crash) when AI is unconfigured, so every downstream
feature can degrade gracefully to detection-only mode.
"""
from __future__ import annotations

from src.ai_providers.base import AIProvider, ProviderError
from src.config import Settings


def get_provider(settings: Settings, name: str | None = None) -> AIProvider | None:
    """Instantiate the configured AI provider, or None if unavailable.

    Args:
        settings: App settings (keys, base URLs, models).
        name: Provider name override; defaults to ``settings.ai_provider``.

    Raises:
        ProviderError: If ``name`` is not a known provider, or the provider
            needs an API key that is not configured.

    Returns:
        A ready-to-use provider, or None when ``name`` is "none" / the
        provider is unconfigured (missing API key).
    """
    provider_name = (name or settings.ai_provider or "none").lower()

    if provider_name == "none":
        return None

    if provider_name == "openai":
        if not settings.openai_api_key:
            return None
        from src.ai_providers.openai_provider import OpenAIProvider

        return OpenAIProvider(settings)

    if provider_name == "anthropic":
        if not settings.anthropic_api_key:
            return None
        from src.ai_providers.anthropic_provider import AnthropicProvider

        return AnthropicProvider(settings)

    if provider_name == "ollama":
        # Local provider — no API key required.
        from src.ai_providers.ollama_provider import OllamaProvider

        return OllamaProvider(settings)

    raise ProviderError(
        f"Unknown AI provider '{provider_name}'. "
        f"Choose one of: openai, anthropic, ollama, none"
    )
