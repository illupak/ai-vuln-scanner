"""Ollama provider adapter (local LLM server, no API key required).

Talks to Ollama's OpenAI-compatible endpoint at ``/v1/chat/completions``
so we can reuse the OpenAI protocol via the ``openai`` SDK pointed at the
local base URL. If the SDK isn't installed, fall back to ``requests``.
"""
from __future__ import annotations

import json
from typing import Any

from src.ai_providers.base import AIProvider, ProviderError, strip_code_fence
from src.config import Settings


class OllamaProvider(AIProvider):
    name = "ollama"

    def __init__(self, settings: Settings, session=None, http_client=None):
        self.settings = settings
        # Test seams: inject a requests.Session or httpx-like client.
        self._session = session
        self._http_client = http_client  # optional httpx-style `.post(json=)`

    def _url(self) -> str:
        base = (self.settings.ollama_base_url or "http://localhost:11434").rstrip("/")
        return f"{base}/api/chat"

    def _payload(self, prompt: str, *, json_mode: bool, temperature: float) -> dict[str, Any]:
        return {
            "model": self.settings.ollama_model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a web security analysis assistant. Be precise and concise.",
                },
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "temperature": temperature,
            **({"format": "json"} if json_mode else {}),
        }

    def _post(self, payload: dict) -> dict:
        if self._http_client is not None:
            resp = self._http_client.post(self._url(), json=payload)
            resp.raise_for_status()
            return resp.json()
        if self._session is not None:
            resp = self._session.post(self._url(), json=payload, timeout=60)
            resp.raise_for_status()
            return resp.json()
        # Default: requests
        try:
            import requests
        except ImportError as exc:  # pragma: no cover - install-dependent
            raise ProviderError(
                "The 'requests' package is required for the Ollama provider."
            ) from exc
        resp = requests.post(self._url(), json=payload, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def complete(
        self,
        prompt: str,
        *,
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> str:
        payload = self._payload(prompt, json_mode=json_mode, temperature=temperature)
        try:
            data = self._post(payload)
        except Exception as exc:  # noqa: BLE001 - any HTTP/connection error
            raise ProviderError(f"Ollama request failed: {exc}") from exc
        try:
            content = data["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ProviderError(
                f"Unexpected Ollama response shape: {json.dumps(data)[:200]}"
            ) from exc
        if not content:
            raise ProviderError("Ollama returned an empty completion.")
        return strip_code_fence(content)