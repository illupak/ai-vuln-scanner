"""Tests for the OWASP Top 10 taxonomy module."""
from src.owasp import (
    OWASP_TOP10_2021,
    CATEGORY_TO_OWASP,
    owasp_code_for,
    owasp_name,
    owasp_label,
    owasp_description,
    owasp_code_for_finding,
    coverage_summary,
)
from src.vuln_models import Finding


def test_all_ten_entries_present():
    assert len(OWASP_TOP10_2021) == 10
    for i in range(1, 11):
        code = f"A{i:02d}"
        assert code in OWASP_TOP10_2021
        name, desc = OWASP_TOP10_2021[code]
        assert name and desc


def test_category_mapping_covers_all_categories():
    assert CATEGORY_TO_OWASP["xss"] == "A03"
    assert CATEGORY_TO_OWASP["sqli"] == "A03"
    assert CATEGORY_TO_OWASP["idor"] == "A01"
    assert CATEGORY_TO_OWASP["ssrf"] == "A10"
    assert CATEGORY_TO_OWASP["misconfig"] == "A05"
    assert CATEGORY_TO_OWASP["crypto"] == "A02"
    assert CATEGORY_TO_OWASP["auth"] == "A07"
    assert CATEGORY_TO_OWASP["outdated"] == "A06"


def test_owasp_code_for_unknown_category_empty():
    assert owasp_code_for("not-a-category") == ""
    assert owasp_code_for("") == ""


def test_owasp_code_for_case_insensitive():
    assert owasp_code_for("SQLI") == "A03"


def test_owasp_name():
    assert owasp_name("A05") == "Security Misconfiguration"
    assert owasp_name("a05") == "Security Misconfiguration"
    assert owasp_name("A05:2021") == "Security Misconfiguration"
    assert owasp_name("ZZ") == "Unknown"


def test_owasp_label():
    assert owasp_label("A03") == "A03:2021 – Injection"
    assert owasp_label("") == "Unknown"


def test_owasp_description_nonempty():
    assert "XSS" in owasp_description("A03") or "Injection" in owasp_description("A03")


def test_code_for_finding_uses_field_then_category():
    f = Finding(name="X", category="sqli", url="http://x/")
    assert owasp_code_for_finding(f) == "A03"
    f2 = Finding(name="X", category="sqli", url="http://x/", owasp="A01")
    assert owasp_code_for_finding(f2) == "A01"


def test_coverage_summary_counts_and_automation():
    findings = [
        Finding(name="a", category="sqli", url="http://x/"),
        Finding(name="b", category="sqli", url="http://y/"),
        Finding(name="c", category="misconfig", url="http://z/"),
        Finding(name="d", category="unknowncat", url="http://w/"),
    ]
    rows = {r["code"]: r for r in coverage_summary(findings)}
    assert rows["A03"]["finding_count"] == 2
    assert rows["A03"]["automated"] is True
    assert rows["A03"]["categories"] == ["sqli"]
    assert rows["A05"]["finding_count"] == 1
    assert rows["A01"]["finding_count"] == 0
    # Session 16: A04 (anti_automation) is now automated.
    assert rows["A04"]["automated"] is True
    # Unknown category is not counted anywhere
    assert sum(r["finding_count"] for r in coverage_summary(findings)) == 3
