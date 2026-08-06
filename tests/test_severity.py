"""Tests for CVSS-like severity scoring."""
import pytest

from src.severity import (
    CATEGORY_BASE,
    label_for,
    score_finding,
    score_with_label,
    severity_summary,
)
from src.vuln_models import Finding


def _f(category="xss", confidence=0.9, evidence="", raw=None, name=None, url="http://x/"):
    return Finding(
        name=name or category.upper(),
        category=category,
        url=url,
        confidence=confidence,
        evidence=evidence,
        raw=raw or {},
    )


def test_category_base_scores_are_set():
    assert CATEGORY_BASE["sqli"] >= CATEGORY_BASE["ssrf"]
    assert CATEGORY_BASE["ssrf"] >= CATEGORY_BASE["idor"]
    assert CATEGORY_BASE["idor"] >= CATEGORY_BASE["xss"]


def test_known_category_uses_base_score():
    s = score_finding(_f("sqli", confidence=0.9, evidence="x" * 500))
    assert 9.0 <= s <= 10.0


def test_unknown_category_falls_back_to_mid():
    s = score_finding(_f("rce", confidence=0.9, evidence="x" * 500))
    assert 5.0 <= s <= 6.0


def test_empty_evidence_does_not_boost_score():
    s1 = score_finding(_f("xss", confidence=0.9, evidence=""))
    s2 = score_finding(_f("xss", confidence=0.9, evidence="<script>alert(1)</script>"))
    assert s2 > s1


def test_long_marker_rich_evidence_near_max():
    base_ev = "ORA-00933 syntax error 127.0.0.1 <script> alert(1) onerror= onload="
    s = score_finding(_f(
        "sqli",
        confidence=0.95,
        evidence=base_ev * 2,
    ))
    assert s >= 9.0


def test_low_confidence_pulls_score_down():
    s_hi = score_finding(_f("sqli", confidence=0.95, evidence="<script>alert(1)</script>"))
    s_lo = score_finding(_f("sqli", confidence=0.3, evidence="<script>alert(1)</script>"))
    assert s_hi - s_lo >= 1.0


def test_ai_false_positive_caps_score_low():
    s = score_finding(_f(
        "sqli",
        confidence=0.95,
        evidence="ORA-00933 syntax error",
        raw={"ai_false_positive": True},
    ))
    assert s <= 2.0


def test_ai_confidence_delta_can_nudge_score():
    base = score_finding(_f("xss", confidence=0.8, evidence="<script>alert(1)</script>"))
    up = score_finding(_f(
        "xss",
        confidence=0.8,
        evidence="<script>alert(1)</script>",
        raw={"ai_confidence_adj": 0.4},
    ))
    down = score_finding(_f(
        "xss",
        confidence=0.8,
        evidence="<script>alert(1)</script>",
        raw={"ai_confidence_adj": -0.4},
    ))
    assert up > base > down


def test_score_is_clamped_to_0_10():
    long_ev = (
        "ORA-00933 syntax error 127.0.0.1 <script> alert(1) onerror= onload="
        " ORA-00933 syntax error 127.0.0.1 <script> alert(1) onerror= onload="
        " ORA-00933 syntax error 127.0.0.1 <script> alert(1) onerror= onload="
        " ORA-00933 syntax error 127.0.0.1 <script> alert(1) onerror= onload="
    )
    s_high = score_finding(_f(
        "sqli",
        confidence=0.99,
        evidence=long_ev,
    ))
    assert s_high <= 10.0
    s_low = score_finding(_f(
        "unknown",
        confidence=0.1,
        evidence="",
        raw={"ai_confidence_adj": -10.0, "ai_false_positive": True},
    ))
    assert s_low >= 0.0


def test_label_for_boundaries():
    assert label_for(9.0) == "Critical"
    assert label_for(8.99) == "High"
    assert label_for(7.0) == "High"
    assert label_for(6.99) == "Medium"
    assert label_for(4.0) == "Medium"
    assert label_for(3.99) == "Low"
    assert label_for(0.1) == "Low"
    assert label_for(0.0) == "Info"


def test_score_with_label_returns_pair():
    s, label = score_with_label(_f("xss", confidence=0.9, evidence="<script>alert(1)</script>"))
    assert isinstance(s, float)
    assert label in {"Critical", "High", "Medium", "Low", "Info"}


def test_severity_summary_counts_per_band():
    findings = [
        _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1 <script>"),  # Critical
        _f("ssrf", 0.8, "<script>alert(1)</script> metadata"),           # High
        _f("idor", 0.7, ""),                                              # Medium
        _f("xss", 0.0, ""),                                               # Medium
        _f(  # AI-FP cap pulls this down to Low
            "sqli",
            0.95,
            "ORA-00933 syntax error 127.0.0.1 <script>",
            raw={"ai_false_positive": True},
        ),
    ]
    summary = severity_summary(findings)
    assert sum(summary.values()) == len(findings)
    assert summary["Critical"] >= 1
    assert summary["High"] >= 1
    assert summary["Low"] >= 1


def test_severity_summary_info_only_when_score_zero():
    """Score of exactly 0.0 (e.g. fully-suppressed FP) lands in Info."""
    from src.severity import score_finding

    f = _f(
        "sqli",
        confidence=0.1,
        evidence="",
        raw={"ai_false_positive": True, "ai_confidence_adj": -10.0},
    )
    assert score_finding(f) == 0.0
    summary = severity_summary([f])
    assert summary["Info"] == 1


def test_severity_summary_empty_input():
    assert severity_summary([]) == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}