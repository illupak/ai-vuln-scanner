"""PDF report generator (reportlab Platypus).

Produces a paginated, professional-looking pentest report. Reuses the same
scoring logic as the Markdown report (src.severity) so both outputs agree.

Text is XML-escaped before rendering; reportlab's built-in fonts cover
Latin-1, and exotic characters are stripped to keep the pipeline robust.
"""
from __future__ import annotations

import html
import re

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from src.report_md import ReportContext
from src.severity import label_for, score_finding, severity_summary
from src.vuln_models import Finding

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#c0392b"),
    "High": colors.HexColor("#e67e22"),
    "Medium": colors.HexColor("#f1c40f"),
    "Low": colors.HexColor("#27ae60"),
    "Info": colors.HexColor("#7f8c8d"),
}

_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean(text: str) -> str:
    """XML-escape and strip control chars reportlab cannot render."""
    if not text:
        return ""
    return html.escape(_UNSAFE.sub("", str(text)))


def _owasp_name(f: Finding) -> str:
    """Human name for a finding's OWASP code ('' when unknown)."""
    code = (f.owasp or "").strip()
    if not code:
        from src.owasp import owasp_code_for
        code = owasp_code_for(f.category)
    if not code:
        return ""
    from src.owasp import owasp_name
    return owasp_name(code)


class _PdfReport:
    def __init__(self, path: str, context: ReportContext):
        self.doc = SimpleDocTemplate(
            path,
            pagesize=A4,
            rightMargin=18 * mm,
            leftMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            title=f"Vulnerability Assessment — {context.target_url}",
        )
        self.styles = getSampleStyleSheet()
        self._mk_styles()
        self.story: list = []

    def _mk_styles(self) -> None:
        ss = self.styles
        self.title = ParagraphStyle("CustTitle", parent=ss["Title"], fontSize=20, spaceAfter=10)
        self.h2 = ParagraphStyle("CustH2", parent=ss["Heading2"], spaceBefore=12, spaceAfter=6)
        self.h3 = ParagraphStyle("CustH3", parent=ss["Heading3"], spaceBefore=8, spaceAfter=4)
        self.body = ParagraphStyle("CustBody", parent=ss["BodyText"], fontSize=9.5, leading=13)
        self.mono = ParagraphStyle(
            "CustMono",
            parent=ss["Code"],
            fontSize=8,
            leading=10,
            backColor=colors.HexColor("#f4f4f4"),
            borderPadding=6,
            spaceBefore=4,
            spaceAfter=8,
        )
        self.center = ParagraphStyle("CustCenter", parent=self.body, alignment=TA_CENTER)

    def _heading(self, text: str, style: ParagraphStyle | None = None) -> None:
        self.story.append(Paragraph(_clean(text), style or self.h2))

    def _p(self, text: str) -> None:
        self.story.append(Paragraph(_clean(text), self.body))

    def _kv(self, label: str, value: str) -> None:
        self.story.append(
            Paragraph(f"<b>{_clean(label)}:</b> {_clean(value)}", self.body)
        )

    def _build_header(self, ctx: ReportContext) -> None:
        self.story.append(Paragraph("Vulnerability Assessment Report", self.title))
        self.story.append(Spacer(1, 4 * mm))
        self._kv("Target", ctx.target_url)
        self._kv("Tool", f"{ctx.tool_name} v{ctx.tool_version}")
        if ctx.report_date:
            self._kv("Date", ctx.report_date)
        if ctx.ai_provider:
            self._kv("AI analysis", ctx.ai_provider)
        self.story.append(Spacer(1, 6 * mm))

    def _build_exec_summary(self, findings: list[Finding], ctx: ReportContext) -> None:
        self._heading("Executive Summary")
        if ctx.exec_summary:
            self._p(ctx.exec_summary)
            self.story.append(Spacer(1, 3 * mm))
        summary = severity_summary(findings)
        rows = [["Severity", "Count"]]
        for label in ["Critical", "High", "Medium", "Low", "Info"]:
            rows.append([label, str(summary[label])])
        rows.append(["Total", str(len(findings))])
        table = Table(rows, colWidths=[60 * mm, 40 * mm], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#bdc3c7")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecf0f1")]),
        ]))
        self.story.append(table)
        self.story.append(Spacer(1, 5 * mm))

    def _build_findings_table(self, findings: list[Finding]) -> None:
        self._heading("Findings Overview")
        if not findings:
            self._p("No vulnerabilities detected.")
            return
        rows = [["Severity", "Score", "Type", "OWASP", "URL", "Param"]]
        for f in findings:
            score = score_finding(f)
            rows.append([
                label_for(score),
                f"{score:.1f}",
                f.category,
                f.owasp or "-",
                f.url,
                f.param or "-",
            ])
        table = Table(
            rows,
            colWidths=[24 * mm, 12 * mm, 16 * mm, 16 * mm, 70 * mm, 20 * mm],
            repeatRows=1,
        )
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bdc3c7")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecf0f1")]),
        ]
        # Tint the severity cell by band.
        for i, f in enumerate(findings, start=1):
            color = SEVERITY_COLORS.get(label_for(score_finding(f)), colors.black)
            style.append(("TEXTCOLOR", (0, i), (0, i), color))
        table.setStyle(TableStyle(style))
        self.story.append(table)
        self.story.append(Spacer(1, 6 * mm))

    def _build_finding_detail(self, f: Finding) -> None:
        score = score_finding(f)
        self._heading(f"{f.name}", self.h3)
        self._kv("URL", f"{f.method} {f.url}")
        if f.param:
            self._kv("Parameter", f.param)
        self._kv("OWASP", f"{f.owasp or '-'} ({_owasp_name(f)})")
        self._kv("Severity", f"{label_for(score)} ({score:.1f}/10)")
        self._kv("Confidence", f"{f.confidence:.0%}")
        self._kv("Detector", f.detector or f.category)
        if f.description:
            self._p(f"<b>Description:</b> {_clean(f.description)}")
        if f.evidence:
            self._p("<b>Evidence:</b>")
            self.story.append(Paragraph(_clean(f.evidence.strip()), self.mono))
        raw = f.raw or {}
        if raw.get("ai_verdict") or raw.get("ai_reasoning") or raw.get("ai_false_positive"):
            bits = []
            if raw.get("ai_verdict"):
                bits.append(f"AI verdict: {raw['ai_verdict']}")
            if raw.get("ai_false_positive"):
                bits.append("flagged as likely false positive by AI")
            if raw.get("ai_reasoning"):
                bits.append(f"AI reasoning: {raw['ai_reasoning']}")
            self._p("<b>AI analysis:</b> " + _clean("; ".join(bits)))
        if f.remediation:
            self._p(f"<b>Remediation:</b> {_clean(f.remediation)}")
        self.story.append(Spacer(1, 4 * mm))

    def _build_remediation(self, ctx: ReportContext) -> None:
        if not ctx.remediation_notes:
            return
        self._heading("Global Remediation Notes")
        self._p(ctx.remediation_notes)

    def _build_owasp_coverage(self, findings: list[Finding]) -> None:
        self._heading("OWASP Top 10 Coverage")
        self._p(
            "Findings are mapped to the OWASP Top 10 (2021). Categories "
            "marked 'no' have no automated detector in this tool and require "
            "manual review."
        )
        from src.owasp import coverage_summary
        rows = [["Code", "Category", "Automated", "Findings"]]
        for row in coverage_summary(findings):
            rows.append([
                row["code"],
                row["name"],
                "yes" if row["automated"] else "no (manual)",
                str(row["finding_count"]),
            ])
        table = Table(
            rows,
            colWidths=[16 * mm, 90 * mm, 30 * mm, 22 * mm],
            repeatRows=1,
            hAlign="LEFT",
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bdc3c7")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecf0f1")]),
        ]))
        self.story.append(table)
        self.story.append(Spacer(1, 5 * mm))

    def _build_methodology(self) -> None:
        self._heading("Methodology")
        self._p(
            "Target endpoint discovery by crawling + content discovery (ffuf); "
            "detection via lightweight heuristic payload probes across XSS, "
            "SQLi, IDOR and SSRF, plus passive header checks for "
            "misconfiguration, crypto, auth and outdated-component issues. "
            "Every finding is mapped to the OWASP Top 10 (2021). Severity is "
            "a CVSS-like 0-10 heuristic score."
        )

    def render(self, findings: list[Finding], ctx: ReportContext) -> str:
        self._build_header(ctx)
        self._build_exec_summary(findings, ctx)
        self._build_findings_table(findings)
        self._build_owasp_coverage(findings)
        for f in sorted(findings, key=score_finding, reverse=True):
            self._build_finding_detail(f)
        self._build_remediation(ctx)
        self._build_methodology()
        self.doc.build(self.story)
        return self.doc.filename


def generate_pdf(findings: list[Finding], path: str, context: ReportContext | None = None) -> str:
    """Render findings to ``path`` as PDF; returns the path written."""
    return _PdfReport(path, context or ReportContext()).render(findings, context or ReportContext())