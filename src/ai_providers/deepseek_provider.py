"""DeepSeek provider adapter.

DeepSeek's API is OpenAI-compatible (Chat Completions at
https://api.deepseek.com, model ``deepseek-chat``), so this adapter reuses
the ``openai`` SDK pointed at DeepSeek's base URL. The SDK is imported
lazily so the package works even before it is installed.

JSON mode: DeepSeek supports ``response_format={"type": "json_object"}``
on ``deepseek-chat`` (their JSON Output feature). Some models / reasoning
modes reject it, so a json_mode call that fails is retried once without
``response_format`` — the analyzer degrades to "no opinion" if the output
is still not valid JSON.
"""
from __future__ import annotations

from src.ai_providers.base import AIProvider, ProviderError, strip_code_fence
from src.config import Settings

DEEPSEEK_DEFAULT_BASE_URL = "https://api.deepseek.com"


class DeepSeekProvider(AIProvider):
    name = "deepseek"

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
            api_key=self.settings.deepseek_api_key,
            base_url=self.settings.deepseek_base_url or DEEPSEEK_DEFAULT_BASE_URL,
        )
        return self._client

    def _chat(
        self,
        client,
        prompt: str,
        *,
        json_mode: bool,
        temperature: float,
    ) -> str:
        kwargs: dict = {
            "model": self.settings.deepseek_model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a web security analysis assistant. Be precise and concise.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": temperature,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            resp = client.chat.completions.create(**kwargs)
        except Exception as exc:  # noqa: BLE001 - surface any SDK/API error
            raise ProviderError(f"DeepSeek API call failed: {exc}") from exc
        content = resp.choices[0].message.content
        if content is None:
            raise ProviderError("DeepSeek returned an empty completion.")
        return strip_code_fence(content)

    def complete(
        self,
        prompt: str,
        *,
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> str:
        client = self._get_client()
        try:
            return self._chat(
                client, prompt, json_mode=json_mode, temperature=temperature
            )
        except ProviderError as exc:
            # DeepSeek's reasoning model (deepseek-reasoner) and some
            # gateway proxies reject response_format; retry plain once.
            if json_mode and "response_format" in str(exc):
                return self._chat(
                    client, prompt, json_mode=False, temperature=temperature
                )
            raise
