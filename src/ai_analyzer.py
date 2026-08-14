"""AI analyzer module: reduce false positives and mutate payloads.

Both analyzers share the same JSON-strict prompt pattern and tolerate any
provider that satisfies the ``AIProvider`` protocol. Errors degrade to
"no opinion" (return the original input unchanged) so the rest of the
pipeline keeps working when AI is unavailable or flaky.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from src.ai_providers.base import AIProvider, ProviderError, strip_code_fence
from src.vuln_models import Finding

log = logging.getLogger(__name__)

VERDICTS = ("likely_true", "false_positive", "needs_review")


def _parse_json_strict(provider: AIProvider, prompt: str, *, temperature: float = 0.0) -> dict[str, Any]:
    """Call the provider with json_mode=True and parse the response.

    Returns an empty dict on parse failure so callers can fall back to
    "no opinion" semantics.
    """
    try:
        raw = provider.complete(prompt, json_mode=True, temperature=temperature)
    except ProviderError as exc:
        log.warning("AI provider error during analysis: %s", exc)
        return {}
    raw = strip_code_fence(raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        log.warning("AI returned non-JSON output (%s): %r", exc, raw[:200])
        return {}


def _finding_context(f: Finding) -> str:
    """Compact, evidence-first context string for the LLM prompt."""
    from src.owasp import owasp_code_for, owasp_name
    code = (f.owasp or "").strip() or owasp_code_for(f.category)
    owasp_line = f"OWASP Top 10: {code} ({owasp_name(code)})" if code else ""
    return (
        f"Category: {f.category}\n"
        f"{owasp_line}\n"
        f"URL: {f.url}\n"
        f"Method: {f.method}\n"
        f"Param: {f.param or '(none)'}\n"
        f"Detector: {f.detector}\n"
        f"Detector confidence: {f.confidence:.2f}\n"
        f"Evidence:\n{f.evidence or '(none)'}\n"
    )


def analyze_finding(provider: AIProvider, finding: Finding) -> Finding:
    """Return a new Finding with verdict-derived confidence/description fields.

    Adds two extra fields via ``Finding.raw``:
        ``ai_verdict``        one of VERDICTS
        ``ai_reasoning``      short explanation
        ``ai_confidence_adj`` float delta applied to confidence

    If the provider is unavailable or returns invalid JSON, the original
    finding is returned unchanged.
    """
    prompt = (
        "You are a senior web application penetration tester reviewing a "
        "candidate vulnerability reported by an automated scanner.\n\n"
        "TASK:\n"
        "Decide whether this finding is a LIKELY TRUE issue, a FALSE POSITIVE, "
        "or NEEDS REVIEW by a human. Be skeptical of generic error-page "
        "signatures and reflection without exploit context.\n\n"
        "Respond with a single JSON object and nothing else (no markdown):\n"
        '{"verdict": "likely_true" | "false_positive" | "needs_review",\n'
        ' "confidence": 0.0-1.0,         # your confidence in your verdict\n'
        ' "confidence_delta": -0.5..+0.5, # apply to detector confidence\n'
        ' "reasoning": "1-2 sentences"}\n\n'
        "Finding under review:\n"
        + _finding_context(finding)
    )
    data = _parse_json_strict(provider, prompt)
    if not data:
        return finding
    verdict = str(data.get("verdict", "")).strip().lower()
    if verdict not in VERDICTS:
        log.warning("AI returned unknown verdict %r — keeping original finding", verdict)
        return finding
    try:
        conf_adj = float(data.get("confidence_delta", 0.0))
    except (TypeError, ValueError):
        conf_adj = 0.0
    # Clamp delta to a sane range so the model can't wildly swing scores.
    conf_adj = max(-0.5, min(0.5, conf_adj))
    new_conf = max(0.0, min(1.0, finding.confidence + conf_adj))
    new = Finding(**{**finding.to_dict(), "confidence": new_conf})
    new.raw = dict(finding.raw)
    new.raw["ai_verdict"] = verdict
    new.raw["ai_confidence_adj"] = conf_adj
    new.raw["ai_reasoning"] = str(data.get("reasoning", "")).strip()[:500]
    if verdict == "false_positive":
        new.raw["ai_false_positive"] = True
    return new


def mutate_payloads(
    provider: AIProvider,
    payload: str,
    *,
    sink: str,
    count: int = 5,
) -> list[str]:
    """Ask the model for ``count`` WAF-bypass-style mutations of ``payload``.

    Returns the original ``payload`` in a one-element list on any failure so
    the caller always has something to try. The original is not duplicated
    if the model already returned valid variants.
    """
    prompt = (
        f"You are generating WAF bypass mutations for a {sink} payload.\n\n"
        "RULES:\n"
        "- Return exactly the requested number of mutations.\n"
        "- Each must be functionally equivalent (same exploit semantics).\n"
        "- Avoid markdown fences — raw text only.\n\n"
        f"Original payload:\n{payload}\n\n"
        f"Return a single JSON object: {{\"mutations\": [\"...\", \"...\", ...]}} "
        f"with exactly {count} entries."
    )
    data = _parse_json_strict(provider, prompt)
    if not data:
        return [payload]
    items = data.get("mutations")
    if not isinstance(items, list) or not items:
        return [payload]
    cleaned: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            cleaned.append(item.strip())
            if len(cleaned) >= count:
                break
    return cleaned or [payload]