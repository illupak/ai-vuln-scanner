"""AI provider protocol.

Every provider adapter (OpenAI, Anthropic, Ollama, ...) implements the
``AIProvider`` protocol: a single ``complete()`` call that returns the
model's raw text output, with optional JSON-mode and temperature control.

Provider adapters must import their SDKs lazily (inside methods) so the
package imports cleanly even when no AI SDK is installed — the tool degrades
to detection-only mode when no provider is configured.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class ProviderError(Exception):
    """Raised when a provider is misconfigured or the call fails."""


class AIProvider(ABC):
    """Abstract interface for any LLM provider."""

    name: str = "abstract"

    @abstractmethod
    def complete(
        self,
        prompt: str,
        *,
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> str:
        """Send a prompt and return the model's text response.

        Args:
            prompt: Full prompt (system + user instructions included).
            json_mode: Ask the provider for a strict JSON object response.
            temperature: Sampling temperature (lower = more deterministic).

        Returns:
            The raw text of the model's completion.
        """


def strip_code_fence(text: str) -> str:
    """Remove markdown code fences and surrounding whitespace from output."""
    t = text.strip()
    if t.startswith("```"):
        # Strip the opening fence line and any trailing fence.
        lines = t.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        t = "\n".join(lines).strip()
    return t
