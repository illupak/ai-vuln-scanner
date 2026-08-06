"""Anthropic provider adapter.

Imports the ``anthropic`` SDK lazily. Uses the Messages API. When no
``anthropic_base_url`` is set, falls back to the SDK's default endpoint.
"""
from __future__ import annotations

from src.ai_providers.base import AIProvider, ProviderError, strip_code_fence
from src.config import Settings


class AnthropicProvider(AIProvider):
    name = "anthropic"

    def __init__(self, settings: Settings, client=None):
        self.settings = settings
        self._client = client

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover - install-dependent path
            raise ProviderError(
                "The 'anthropic' package is not installed. Install it with "
                "`pip install anthropic` or choose another provider."
            ) from exc
        self._client = anthropic.Anthropic(
            api_key=self.settings.anthropic_api_key,
            base_url=self.settings.anthropic_base_url or None,
        )
        return self._client

    def complete(
        self,
        prompt: str,
        *,
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> str:
        client = self._get_client()
        kwargs: dict = {
            "model": self.settings.anthropic_model,
            "max_tokens": 4096,
            "temperature": temperature,
            "system": "You are a web security analysis assistant. Be precise and concise.",
            "messages": [{"role": "user", "content": prompt}],
        }
        if json_mode:
            # Anthropic does not have a response_format; instruct in the prompt
            # and clamp temperature for deterministic JSON.
            prompt = (
                prompt
                + "\n\nRespond with a single valid JSON object and nothing else — no markdown fences."
            )
            kwargs["messages"] = [{"role": "user", "content": prompt}]
            kwargs["temperature"] = 0.0
        try:
            resp = client.messages.create(**kwargs)
        except Exception as exc:  # noqa: BLE001 - surface any SDK/API error
            raise ProviderError(f"Anthropic API call failed: {exc}") from exc
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        )
        if not text:
            raise ProviderError("Anthropic returned an empty completion.")
        return strip_code_fence(text)