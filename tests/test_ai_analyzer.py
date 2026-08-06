"""Tests for the AI analyzer: FP reduction + payload mutation."""
import json

import pytest

from src.ai_analyzer import analyze_finding, mutate_payloads, VERDICTS
from src.ai_providers.base import AIProvider, ProviderError
from src.vuln_models import Finding


class FakeProvider(AIProvider):
    """In-memory provider; queue canned responses per call."""

    name = "fake"

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.json_modes = []

    def complete(self, prompt, *, json_mode=False, temperature=0.2):
        self.calls.append(prompt)
        self.json_modes.append(json_mode)
        if not self.responses:
            raise ProviderError("no canned response")
        return self.responses.pop(0)


def _finding(confidence=0.7):
    return Finding(
        name="XSS",
        category="xss",
        url="http://x/echo",
        method="GET",
        param="q",
        confidence=confidence,
        evidence='<script>alert(1)</script> reflected in <div>',
        detector="XSSDetector",
    )


def test_verdicts_tuple_is_stable():
    assert VERDICTS == ("likely_true", "false_positive", "needs_review")


def test_analyze_true_positive_raises_confidence():
    canned = json.dumps({
        "verdict": "likely_true",
        "confidence": 0.9,
        "confidence_delta": 0.2,
        "reasoning": "Reflection in an executable context",
    })
    provider = FakeProvider([canned])
    orig = _finding(confidence=0.7)
    out = analyze_finding(provider, orig)
    assert out.confidence == pytest.approx(0.9)
    assert out.raw["ai_verdict"] == "likely_true"
    assert out.raw["ai_reasoning"].startswith("Reflection")
    # A new object, not the same instance mutated
    assert out is not orig
    # But the original is untouched
    assert orig.confidence == pytest.approx(0.7)
    assert orig.raw == {}


def test_analyze_false_positive_flags_and_lowers_confidence():
    canned = json.dumps({
        "verdict": "false_positive",
        "confidence": 0.85,
        "confidence_delta": -0.4,
        "reasoning": "Error page is generic; no sink reached",
    })
    provider = FakeProvider([canned])
    out = analyze_finding(provider, _finding(confidence=0.7))
    assert out.confidence == pytest.approx(0.3)
    assert out.raw["ai_false_positive"] is True
    assert out.raw["ai_verdict"] == "false_positive"


def test_analyze_clamps_delta_to_bounds():
    canned = json.dumps({
        "verdict": "likely_true",
        "confidence": 0.9,
        "confidence_delta": 9.0,  # wildly out of range
        "reasoning": "x",
    })
    provider = FakeProvider([canned])
    out = analyze_finding(provider, _finding(confidence=0.7))
    assert out.confidence == pytest.approx(1.0)  # 0.7 + clamped 0.5


def test_analyze_unknown_verdict_keeps_original():
    canned = json.dumps({"verdict": "maybe?", "confidence_delta": 0.1, "reasoning": "?"})
    provider = FakeProvider([canned])
    orig = _finding()
    out = analyze_finding(provider, orig)
    assert out is orig
    assert out.raw == {}  # untouched


def test_analyze_provider_error_keeps_original():
    provider = FakeProvider([])  # raises ProviderError
    orig = _finding()
    out = analyze_finding(provider, orig)
    assert out is orig


def test_analyze_non_json_keeps_original():
    provider = FakeProvider(["```\nnot json at all\n```"])
    orig = _finding()
    out = analyze_finding(provider, orig)
    assert out is orig


def test_analyze_requests_json_mode():
    provider = FakeProvider([json.dumps({"verdict": "needs_review", "confidence_delta": 0.0, "reasoning": "?"})])
    analyze_finding(provider, _finding())
    assert provider.json_modes == [True]


def test_mutate_returns_original_on_error():
    provider = FakeProvider([])
    assert mutate_payloads(provider, "<script>alert(1)</script>", sink="xss") == [
        "<script>alert(1)</script>"
    ]


def test_mutate_parses_mutations_and_limits_count():
    canned = json.dumps({
        "mutations": ["<scr<script>ipt>alert(1)</scr</script>ipt>", "<svg onload=alert(1)>", "x", "y", "z", "w"]
    })
    provider = FakeProvider([canned])
    out = mutate_payloads(provider, "<script>alert(1)</script>", sink="xss", count=3)
    assert out == ["<scr<script>ipt>alert(1)</scr</script>ipt>", "<svg onload=alert(1)>", "x"]


def test_mutate_non_list_response_falls_back():
    canned = json.dumps({"mutations": "oops not a list"})
    provider = FakeProvider([canned])
    out = mutate_payloads(provider, "p", sink="sqli")
    assert out == ["p"]


def test_mutate_empty_strings_filtered():
    canned = json.dumps({"mutations": ["", "  ", "real"]})
    provider = FakeProvider([canned])
    out = mutate_payloads(provider, "p", sink="sqli", count=5)
    assert out == ["real"]