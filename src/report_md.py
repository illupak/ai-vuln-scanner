"""Markdown report generator.

Produces a human-readable vulnerability report from a list of Findings.
All findings are scored through :mod:`src.severity` at render time so the
markdown always reflects the latest scoring logic.

Severity counts, per-finding detail, and a methodology footer are included.
AI-provided remarks (exec summary / per-finding reasoning) are embedded when
present on the finding or in the context.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from src.severity import label_for, score_finding, severity_summary
from src.vuln_models import Finding

CATEGORY_HUMAN = {
    "xss": "Cross-Site Scripting (XSS)",
    "sqli": "SQL Injection",
    "idor": "Insecure Direct Object Reference (IDOR)",
    "ssrf": "Server-Side Request Forgery (SSRF)",
}


@dataclass
class ReportContext:
    """Non-finding metadata merged into the report header."""

    target_url: str = ""
    tool_name: str = "AI-Powered Pentest Scanner"
    tool_version: str = "1.0.0"
    report_date: str = ""
    ai_provider: str = ""          # human name, e.g. "OpenAI" or "Ollama"
    exec_summary: str = ""         # optional AI-generated executive summary
    remediation_notes: str = ""    # optional global remediation guidance
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _esc(text: str) -> str:
    """Escape pipe + newlines inside a table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _ai_notes(f: Finding) -> str:
    """Render any AI remarks attached to a finding by analyze_finding()."""
    raw = f.raw or {}
    if not raw.get("ai_reasoning") and "ai_false_positive" not in raw:
        return ""
    parts = []
    if raw.get("ai_verdict"):
        parts.append(f"**AI verdict:** {raw['ai_verdict']}")
    if raw.get("ai_false_positive"):
        parts.append("*flagged as a likely false positive by AI*")
    if raw.get("ai_reasoning"):
        parts.append(f"**AI reasoning:** {raw['ai_reasoning']}")
    return "\n\n" + "  \n".join(parts) if parts else ""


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


def _owasp_coverage_block(findings: list[Finding]) -> str:
    """Render the OWASP Top 10 coverage table (A01-A10 + findings counts)."""
    from src.owasp import coverage_summary
    rows = coverage_summary(findings)
    lines = [
        "| Code | Category | Automated | Findings |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['code']} | {_esc(row['name'])} "
            f"| {'yes' if row['automated'] else 'no (manual)'} "
            f"| {row['finding_count']} |"
        )
    return "\n".join(lines)


def _severity_summary_block(findings: list[Finding]) -> str:
    summary = severity_summary(findings)
    order = ["Critical", "High", "Medium", "Low", "Info"]
    total = len(findings)
    bar = "".join(
        f"\n- **{label}:** {summary[label]}" for label in order
    )
    return f"{total} finding{'s' if total != 1 else ''} reported.{bar}"


def generate_markdown(findings: list[Finding], context: ReportContext | None = None) -> str:
    """Return the full report as a markdown string."""
    ctx = context or ReportContext()
    out: list[str] = []

    out.append(f"# Vulnerability Assessment Report")
    out.append("")
    out.append(f"**Target:** `{ctx.target_url}`")
    out.append(f"**Tool:** {ctx.tool_name} v{ctx.tool_version}")
    if ctx.report_date:
        out.append(f"**Date:** {ctx.report_date}")
    if ctx.ai_provider:
        out.append(f"**AI analysis:** {ctx.ai_provider}")
    out.append("")

    # Executive summary
    out.append("## Executive Summary")
    out.append("")
    if ctx.exec_summary:
        out.append(ctx.exec_summary.strip())
        out.append("")
    out.append(_severity_summary_block(findings))
    out.append("")

    # Findings table
    out.append("## Findings")
    out.append("")
    if findings:
        mde_table = ["| Severity | Score | Type | OWASP | URL | Param |"]
        mde_table.append("|---|---|---|---|---|---|")
        for f in findings:
            score = score_finding(f)
            mde_table.append(
                f"| {label_for(score)} | {score:.1f} | {_esc(f.category)} "
                f"| {_esc(f.owasp or '-')} "
                f"| {_esc(f.url)} | {_esc(f.param) or '-'} |"
            )
        out.append("\n".join(mde_table))
        out.append("")
    else:
        out.append("_No vulnerabilities detected._")
        out.append("")

    # OWASP Top 10 coverage
    out.append("## OWASP Top 10 Coverage")
    out.append("")
    out.append(
        "Findings are mapped to the OWASP Top 10 (2021). Categories marked "
        "`no (manual)` have no automated detector in this tool and require "
        "manual review."
    )
    out.append("")
    out.append(_owasp_coverage_block(findings))
    out.append("")

    # Per-finding detail
    for i, f in enumerate(sorted(
        findings, key=lambda x: score_finding(x), reverse=True
    ), start=1):
        score = score_finding(f)
        out.append(f"## {i}. {f.name}")
        out.append("")
        out.append(f"- **URL:** `{_esc(f.url)}`")
        eps = (f.raw or {}).get("affected_endpoints")
        if isinstance(eps, list) and len(eps) > 1:
            shown = ", ".join(f"`{_esc(u)}`" for u in eps[:8])
            more = f" +{len(eps) - 8} more" if len(eps) > 8 else ""
            out.append(f"- **Affected endpoints ({len(eps)}):** {shown}{more}")
        out.append(f"- **Method:** {_esc(f.method)}")
        if f.param:
            out.append(f"- **Parameter:** `{_esc(f.param)}`")
        out.append(f"- **OWASP:** {_esc(f.owasp or '-')} ({_esc(_owasp_name(f))})")
        out.append(f"- **Severity:** {label_for(score)} ({score:.1f}/10)")
        out.append(f"- **Confidence:** {f.confidence:.0%}")
        out.append(f"- **Detector:** {_esc(f.detector) or f.category}")
        out.append("")
        if f.description:
            out.append(f"**Description:** {f.description}")
            out.append("")
        if f.evidence:
            out.append("**Evidence:**")
            out.append("")
            out.append("```")
            out.append(f.evidence.strip())
            out.append("```")
            out.append("")
        ai = _ai_notes(f)
        if ai:
            out.append(ai)
            out.append("")
        if f.remediation:
            out.append(f"**Remediation:** {f.remediation}")
            out.append("")

    if ctx.remediation_notes:
        out.append("## Global Remediation Notes")
        out.append("")
        out.append(ctx.remediation_notes.strip())
        out.append("")

    out.append("## Methodology")
    out.append("")
    out.append(
        "Target endpoint discovery by crawling + content discovery (ffuf); "
        "detection via lightweight heuristic payload probes across XSS, SQLi, "
        "IDOR and SSRF, plus passive header checks for misconfiguration, "
        "crypto, auth and outdated-component issues. Every finding is mapped "
        "to the OWASP Top 10 (2021). Severity is a CVSS-like 0–10 heuristic "
        "score."
    )
    out.append("")

    return "\n".join(out).rstrip() + "\n"


def write_markdown_report(findings: list[Finding], path: str, context: ReportContext | None = None) -> str:
    """Write the report to ``path`` and return the markdown content."""
    content = generate_markdown(findings, context)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return content