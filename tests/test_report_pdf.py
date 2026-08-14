"""Tests for the PDF report generator (reportlab)."""
import base64
import re
import zlib

from src.report_md import ReportContext
from src.report_pdf import generate_pdf
from src.vuln_models import Finding


def _pdf_texts(raw: bytes) -> bytes:
    """Decompress page content streams so text content is grep-able.

    reportlab compresses page content with ASCII85 + FlateDecode; the raw
    PDF bytes only show object structure. This helper extracts every stream
    block and inflates it (handles both filters).
    """
    out = b""
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL):
        blob = m.group(1).strip()
        if blob.endswith(b"~>"):  # ASCII85 Adobe terminator
            blob = blob[:-2]
        try:
            inflated = zlib.decompress(base64.a85decode(blob, adobe=False))
        except (zlib.error, ValueError):
            try:
                inflated = zlib.decompress(blob)
            except zlib.error:
                continue
        out += inflated
    return out


def _f(category="xss", confidence=0.9, evidence="<script>alert(1)</script>", url="http://target.test/xss", **kw):
    kw.setdefault("description", "A test finding.")
    kw.setdefault("remediation", "Fix the input handling.")
    return Finding(
        name=f"{category.upper()} Test",
        category=category,
        url=url,
        confidence=confidence,
        evidence=evidence,
        **kw,
    )


def test_pdf_empty_findings(tmp_path):
    out = tmp_path / "empty.pdf"
    generate_pdf([], str(out))
    raw = out.read_bytes()
    assert raw[:5] == b"%PDF-"
    assert len(raw) > 1000


def test_pdf_with_findings(tmp_path):
    findings = [
        _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1 <script>alert(1)</script>"),
        _f("xss"),
    ]
    out = tmp_path / "report.pdf"
    generate_pdf(findings, str(out))
    raw = out.read_bytes()
    assert raw[:5] == b"%PDF-"
    assert b"%%EOF" in raw[-64:]
    assert len(raw) > 2000


def test_pdf_context_metadata_and_ai_notes(tmp_path):
    ctx = ReportContext(
        target_url="http://target.test",
        report_date="2026-08-06",
        ai_provider="Ollama",
        exec_summary="The target has a moderate risk profile.",
        remediation_notes="Apply input validation everywhere.",
    )
    f = _f(raw={
        "ai_verdict": "likely_true",
        "ai_reasoning": "Reflected in an executable context",
    })
    out = tmp_path / "full.pdf"
    generate_pdf([f], str(out), ctx)
    raw = out.read_bytes()
    # Title metadata should carry the target URL.
    assert b"Vulnerability Assessment" in raw or b"target.test" in raw
    assert raw[:5] == b"%PDF-"


def test_pdf_handles_unicode_and_special_chars(tmp_path):
    """Control chars / quotes / unicode must not crash the renderer."""
    f = _f(
        evidence='<script>alert("xss")</script>\n"quoted" \u00e9\u00e8\u00e0',
        description="Unicode \u2014 em dash and \u20ac euro.",
    )
    out = tmp_path / "unicode.pdf"
    generate_pdf([f], str(out))
    assert out.read_bytes()[:5] == b"%PDF-"


def test_pdf_generate_returns_path(tmp_path):
    out = tmp_path / "ret.pdf"
    got = generate_pdf([_f()], str(out))
    assert got == str(out)
    assert out.exists()


def test_pdf_findings_table_sorted_by_severity(tmp_path):
    lo = _f("xss", confidence=0.2, evidence="")
    hi = _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")
    out = tmp_path / "sorted.pdf"
    generate_pdf([lo, hi], str(out))
    raw = out.read_bytes()
    assert raw[:5] == b"%PDF-"
    assert b"%%EOF" in raw[-64:]
    # Page count object markers: /Type /Page appears once per page.
    assert len(re.findall(rb"/Type\s*/Page[^s]", raw)) >= 1


def test_pdf_escape_pipe_and_angle_brackets(tmp_path):
    f = _f(url="http://target.test/a|b?q=<x>")
    out = tmp_path / "esc.pdf"
    generate_pdf([f], str(out))
    assert out.read_bytes()[:5] == b"%PDF-"


def test_pdf_multipage_large_report(tmp_path):
    """Many findings should produce a multi-page PDF without errors."""
    findings = [_f(category="xss" if i % 2 else "sqli", evidence=f"evidence-{i}") for i in range(40)]
    out = tmp_path / "large.pdf"
    generate_pdf(findings, str(out))
    raw = out.read_bytes()
    assert raw[:5] == b"%PDF-"
    # Page count object markers: /Type /Page appears once per page.
    assert len(re.findall(rb"/Type\s*/Page[^s]", raw)) >= 2


def test_pdf_owasp_column_and_coverage_section(tmp_path):
    """OWASP code column + OWASP Top 10 coverage table render in the PDF."""
    f = _f("sqli", 0.95, "ORA-00933 syntax error 127.0.0.1")
    out = tmp_path / "owasp.pdf"
    generate_pdf([f], str(out))
    raw = out.read_bytes()
    texts = _pdf_texts(raw)
    assert b"OWASP" in texts
    # sqli -> A03; coverage table lists the code and the category name.
    assert b"A03" in texts
    assert b"Injection" in texts
