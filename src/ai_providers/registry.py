"""Provider factory: build the right AIProvider from settings.

Returns ``None`` (not a crash) when AI is unconfigured, so every downstream
feature can degrade gracefully to detection-only mode.

Custom providers can be plugged in at runtime: a plugin module calls
``register_provider(cls)`` with a subclass of :class:`AIProvider`, and
``get_provider`` resolves it by ``cls.name``.
"""
from __future__ import annotations

from src.ai_providers.base import AIProvider, ProviderError
from src.config import Settings

# Plugins register extra provider classes here; built-ins remain hardcoded
# below so the tool works even with zero plugins.
_PROVIDER_REGISTRY: dict[str, type[AIProvider]] = {}


def register_provider(cls: type[AIProvider]) -> type[AIProvider]:
    """Class decorator: add a custom AI provider by ``cls.name``.

    Example plugin module (``plugins/my_provider.py``)::

        from src.ai_providers.base import AIProvider
        from src.ai_providers.registry import register_provider

        @register_provider
        class GroqProvider(AIProvider):
            name = "groq"
            def complete(self, prompt, *, json_mode=False, temperature=0.2) -> str:
                ...

    ``name`` must be lowercase and unique.
    """
    if not getattr(cls, "name", "") or not cls.name.strip():
        raise ValueError(f"{cls.__name__} must define a non-empty `name`")
    key = cls.name.lower()
    if key in _PROVIDER_REGISTRY:
        raise ValueError(f"AI provider already registered: {key}")
    _PROVIDER_REGISTRY[key] = cls
    return cls


def registered_providers() -> tuple[str, ...]:
    """Names of plugin-registered providers (built-ins not included)."""
    return tuple(sorted(_PROVIDER_REGISTRY))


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

    # Plugin-registered providers win over built-ins (allows overriding).
    plugin_cls = _PROVIDER_REGISTRY.get(provider_name)
    if plugin_cls is not None:
        return plugin_cls(settings)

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

    if provider_name == "deepseek":
        if not settings.deepseek_api_key:
            return None
        from src.ai_providers.deepseek_provider import DeepSeekProvider

        return DeepSeekProvider(settings)

    if provider_name == "ollama":
        # Local provider — no API key required.
        from src.ai_providers.ollama_provider import OllamaProvider

        return OllamaProvider(settings)

    extras = ""
    if _PROVIDER_REGISTRY:
        extras = f" (plugins: {', '.join(registered_providers())})"
    raise ProviderError(
        f"Unknown AI provider '{provider_name}'. "
        f"Choose one of: openai, anthropic, deepseek, ollama, none{extras}"
    )
