"""OpenAI provider adapter.

Imports the ``openai`` SDK lazily so the package works even before the
SDK is installed. Supports a custom base URL (proxies / local gateways).
"""
from __future__ import annotations

from src.ai_providers.base import AIProvider, ProviderError, strip_code_fence
from src.config import Settings


class OpenAIProvider(AIProvider):
    name = "openai"

    def __init__(self, settings: Settings, client=None):
        self.settings = settings
        # Test seam: a caller may inject a fake client.
        self._client = client

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            from openai import OpenAI
        except ImportError as exc:  # pragma: no cover - install-dependent path
            raise ProviderError(
                "The 'openai' package is not installed. Install it with "
                "`pip install openai` or choose another provider."
            ) from exc
        self._client = OpenAI(
            api_key=self.settings.openai_api_key,
            base_url=self.settings.openai_base_url or None,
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
            "model": self.settings.openai_model,
            "messages": [
                {"role": "system", "content": "You are a web security analysis assistant. Be precise and concise."},
                {"role": "user", "content": prompt},
            ],
            "temperature": temperature,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            resp = client.chat.completions.create(**kwargs)
        except Exception as exc:  # noqa: BLE001 - surface any SDK/API error
            raise ProviderError(f"OpenAI API call failed: {exc}") from exc
        content = resp.choices[0].message.content
        if content is None:
            raise ProviderError("OpenAI returned an empty completion.")
        return strip_code_fence(content)