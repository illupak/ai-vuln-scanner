"""Tests for the AI report writer."""
import json

import pytest

from src.ai_providers.base import AIProvider
from src.ai_report_writer import (
    annotate_findings,
    augment_report,
)
from src.vuln_models import Finding


class FakeProvider(AIProvider):
    """Captures prompts and returns canned JSON for deterministic tests."""

    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.calls: list[dict] = []
        self.name = "fake"

    def complete(self, prompt: str, *, json_mode: bool = False, temperature: float = 0.2) -> str:
        self.calls.append({"prompt": prompt, "json_mode": json_mode, "temperature": temperature})
        if not self.responses:
            return ""
        return self.responses.pop(0)


def _f(category="xss", confidence=0.9, evidence="<script>alert(1)</script>", **kw):
    return Finding(
        name=f"{category.upper()} Test",
        category=category,
        url="http://target.test/x",
        confidence=confidence,
        evidence=evidence,
        description="d",
        remediation="r",
        **kw,
    )


# ---------------------------------------------------------------------------
# augment_report
# ---------------------------------------------------------------------------


def test_augment_report_no_provider_returns_empty_context():
    ctx = augment_report([], "http://t", None)
    assert ctx.target_url == "http://t"
    assert ctx.exec_summary == ""
    assert ctx.remediation_notes == ""
    assert ctx.ai_provider == ""


def test_augment_report_no_findings_returns_default_text():
    provider = FakeProvider([])
    ctx = augment_report([], "http://t", provider)
    # No AI call made — defaults are produced locally.
    assert provider.calls == []
    assert "No vulnerabilities" in ctx.exec_summary
    assert "Continue periodic" in ctx.remediation_notes


def test_augment_report_extracts_exec_summary_and_remediation():
    provider = FakeProvider([json.dumps({
        "executive_summary": "Critical exposure to SQL injection.",
        "remediation_notes": "Use parameterised queries everywhere.",
    })])
    findings = [_f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")]
    ctx = augment_report(findings, "http://t", provider)
    assert ctx.exec_summary == "Critical exposure to SQL injection."
    assert ctx.remediation_notes == "Use parameterised queries everywhere."
    assert ctx.ai_provider == "fake"
    # Provider was called once with json_mode=True.
    assert len(provider.calls) == 1
    assert provider.calls[0]["json_mode"] is True


def test_augment_report_strips_code_fences():
    provider = FakeProvider(['```json\n{"executive_summary": "hi", "remediation_notes": "do X"}\n```'])
    ctx = augment_report([_f()], "http://t", provider)
    assert ctx.exec_summary == "hi"
    assert ctx.remediation_notes == "do X"


def test_augment_report_handles_invalid_json_gracefully():
    provider = FakeProvider(["not json"])
    ctx = augment_report([_f()], "http://t", provider)
    # No exception; empty fields.
    assert ctx.exec_summary == ""
    assert ctx.remediation_notes == ""


def test_augment_report_handles_provider_exception():
    class BoomProvider(AIProvider):
        name = "boom"

        def complete(self, prompt, *, json_mode=False, temperature=0.2):
            raise RuntimeError("provider down")

    ctx = augment_report([_f()], "http://t", BoomProvider())
    assert ctx.exec_summary == ""
    assert ctx.remediation_notes == ""


def test_augment_report_handles_non_dict_json():
    provider = FakeProvider(["[1, 2, 3]"])
    ctx = augment_report([_f()], "http://t", provider)
    assert ctx.exec_summary == ""
    assert ctx.remediation_notes == ""


def test_augment_report_truncates_long_evidence():
    long_ev = "A" * 5000
    provider = FakeProvider([json.dumps({"executive_summary": "x", "remediation_notes": "y"})])
    ctx = augment_report([_f(evidence=long_ev)], "http://t", provider)
    # The prompt sent to the provider must have truncated evidence.
    prompt = provider.calls[0]["prompt"]
    assert "A" * 1500 not in prompt
    assert "..." in prompt


def test_augment_report_prompts_include_severity_totals():
    provider = FakeProvider([json.dumps({"executive_summary": "x", "remediation_notes": "y"})])
    findings = [
        _f("sqli", 0.95, "ORA-00933"),
        _f("xss"),
        _f("xss", confidence=0.2, evidence=""),
    ]
    augment_report(findings, "http://t", provider)
    prompt = provider.calls[0]["prompt"]
    assert "Critical:" in prompt
    assert "High:" in prompt
    assert "Medium:" in prompt


# ---------------------------------------------------------------------------
# annotate_findings
# ---------------------------------------------------------------------------


def test_annotate_findings_no_provider_is_noop():
    f = _f()
    out = annotate_findings([f], None)
    assert out[0] is f
    assert (f.raw or {}) == {}


def test_annotate_findings_attaches_ai_remediation_and_rationale():
    provider = FakeProvider([
        json.dumps({"remediation": "Use parameterised queries.", "rationale": "Allows auth bypass."}),
        json.dumps({"remediation": "Encode output.", "rationale": "XSS in HTML context."}),
    ])
    findings = [_f("sqli", 0.95, "ORA-00933"), _f("xss")]
    annotate_findings(findings, provider)
    assert findings[0].raw["ai_remediation"] == "Use parameterised queries."
    assert findings[0].raw["ai_rationale"] == "Allows auth bypass."
    assert findings[1].raw["ai_remediation"] == "Encode output."
    assert findings[1].raw["ai_rationale"] == "XSS in HTML context."
    # One call per finding, json_mode=True.
    assert len(provider.calls) == 2
    assert all(c["json_mode"] for c in provider.calls)


def test_annotate_findings_handles_provider_error_per_finding(caplog):
    class FlakyProvider(AIProvider):
        name = "flaky"
        def __init__(self):
            self.calls = 0
        def complete(self, prompt, *, json_mode=False, temperature=0.2):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("boom")
            return json.dumps({"remediation": "x", "rationale": "y"})

    provider = FlakyProvider()
    f1, f2 = _f("sqli", 0.95, "ORA-00933"), _f("xss")
    with caplog.at_level("WARNING"):
        annotate_findings([f1, f2], provider)
    # First finding fails — no raw data attached.
    assert (f1.raw or {}) == {}
    # Second finding succeeds.
    assert f2.raw["ai_remediation"] == "x"
    assert any("AI per-finding generation failed" in r.message for r in caplog.records)


def test_annotate_findings_preserves_existing_raw():
    f = _f(raw={"existing": "value", "ai_false_positive": True})
    provider = FakeProvider([json.dumps({"remediation": "X", "rationale": "Y"})])
    annotate_findings([f], provider)
    assert f.raw["existing"] == "value"
    assert f.raw["ai_false_positive"] is True
    assert f.raw["ai_remediation"] == "X"
    assert f.raw["ai_rationale"] == "Y"


def test_annotate_findings_handles_invalid_json_per_finding():
    provider = FakeProvider(["not json"])
    f = _f()
    annotate_findings([f], provider)
    # No exception, no ai_* fields attached.
    assert "ai_remediation" not in (f.raw or {})


def test_annotate_findings_handles_partial_json_response():
    # Only remediation, no rationale — should still attach what it can.
    provider = FakeProvider([json.dumps({"remediation": "Just fix it."})])
    f = _f()
    annotate_findings([f], provider)
    assert f.raw["ai_remediation"] == "Just fix it."
    assert "ai_rationale" not in f.raw


def test_annotate_findings_returns_same_list():
    f = _f()
    provider = FakeProvider([json.dumps({"remediation": "x", "rationale": "y"})])
    out = annotate_findings([f], provider)
    assert out is not None
    assert out[0] is f
