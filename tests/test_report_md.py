"""Tests for the Markdown report generator."""
from src.report_md import (
    ReportContext,
    generate_markdown,
    write_markdown_report,
)
from src.vuln_models import Finding


def _f(category="xss", confidence=0.9, evidence="<script>alert(1)</script>", url="http://target.test/xss", **kw):
    return Finding(
        name=f"{category.upper()} Test",
        category=category,
        url=url,
        confidence=confidence,
        evidence=evidence,
        description="A test finding.",
        remediation="Fix the input handling.",
        **kw,
    )


def test_empty_findings_report():
    md = generate_markdown([])
    assert "# Vulnerability Assessment Report" in md
    assert "0 findings reported" in md
    assert "No vulnerabilities detected" in md
    assert "Methodology" in md


def test_report_includes_header_metadata():
    ctx = ReportContext(
        target_url="http://target.test",
        report_date="2026-08-06",
        ai_provider="Ollama",
    )
    md = generate_markdown([_f()], ctx)
    assert "http://target.test" in md
    assert "2026-08-06" in md
    assert "Ollama" in md
    assert "AI analysis" in md


def test_report_includes_severity_summary():
    md = generate_markdown([_f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")])
    assert "1 finding reported" in md
    assert "Critical" in md


def test_findings_table_has_rows():
    findings = [_f("xss"), _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")]
    md = generate_markdown(findings)
    assert "| Severity | Score | Type | OWASP | URL | Param |" in md
    assert "| xss |" in md
    assert "| sqli |" in md


def test_pipe_in_url_is_escaped_in_table():
    f = _f(url="http://target.test/a|b")
    md = generate_markdown([f])
    # The escaped pipe keeps the table intact: row must contain the escaped form
    assert "a\\|b" in md


def test_per_finding_detail_sections():
    md = generate_markdown([_f()])
    assert "## 1. XSS Test" in md
    assert "**URL:**" in md
    assert "**Method:** GET" in md
    assert "**Severity:**" in md
    assert "**Confidence:** 90%" in md
    assert "**Evidence:**" in md
    assert "<script>alert(1)</script>" in md
    assert "**Remediation:** Fix the input handling." in md


def test_findings_sorted_by_severity_desc():
    lo = _f("xss", confidence=0.2, evidence="")
    hi = _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")
    md = generate_markdown([lo, hi])
    assert md.index("## 1. SQLI Test") < md.index("## 2. XSS Test")


def test_ai_notes_embedded():
    f = _f(raw={
        "ai_verdict": "likely_true",
        "ai_reasoning": "Reflected in an executable context",
    })
    md = generate_markdown([f])
    assert "**AI verdict:** likely_true" in md
    assert "Reflected in an executable context" in md


def test_ai_false_positive_flagged():
    f = _f(raw={"ai_false_positive": True})
    md = generate_markdown([f])
    assert "likely false positive" in md


def test_exec_summary_and_global_remediation_included():
    ctx = ReportContext(
        exec_summary="The target has a moderate risk profile.",
        remediation_notes="Apply input validation everywhere.",
    )
    md = generate_markdown([_f()], ctx)
    assert "The target has a moderate risk profile." in md
    assert "## Global Remediation Notes" in md
    assert "Apply input validation everywhere." in md


def test_owasp_coverage_section_present():
    md = generate_markdown([_f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")])
    assert "## OWASP Top 10 Coverage" in md
    assert "| Code | Category | Automated | Findings |" in md
    assert "| A01 |" in md          # all ten rows render
    assert "| A10 |" in md
    assert "| A03 |" in md          # sqli maps to A03
    assert "| 1 |" in md            # one finding counted


def test_owasp_column_and_detail_line():
    md = generate_markdown([_f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")])
    assert "| A03 |" in md          # findings table owasp column
    assert "**OWASP:**" in md
    assert "Injection" in md        # A03 human name in detail section


def test_write_markdown_report_returns_content_and_writes(tmp_path):
    out = tmp_path / "report.md"
    content = write_markdown_report([_f()], str(out))
    assert out.exists()
    assert out.read_text(encoding="utf-8") == content
    assert content.startswith("# Vulnerability Assessment Report")
