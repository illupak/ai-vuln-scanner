"""AI-driven report augmentation.

Uses an :class:`AIProvider` to enrich a vulnerability report with:
  - an executive summary
  - global remediation guidance
  - per-finding remediation advice (attached to each Finding's ``raw``)

The module degrades gracefully when ``provider`` is ``None`` — in that case
the returned context has empty text fields and findings are returned unchanged.

All prompts request a strict-JSON response so downstream parsing is deterministic.
"""
from __future__ import annotations

import json
import logging
from typing import Optional

from src.ai_providers.base import AIProvider, strip_code_fence
from src.owasp import owasp_code_for
from src.report_md import ReportContext
from src.severity import label_for, score_finding, severity_summary
from src.vuln_models import Finding

logger = logging.getLogger(__name__)

MAX_EVIDENCE_CHARS = 800
MAX_FINDINGS_FOR_GLOBAL = 20


def _serialize_findings(findings: list[Finding]) -> list[dict]:
    """Convert findings to compact, JSON-safe dicts for prompts."""
    out: list[dict] = []
    for f in findings:
        score = score_finding(f)
        evidence = (f.evidence or "").strip()
        if len(evidence) > MAX_EVIDENCE_CHARS:
            evidence = evidence[:MAX_EVIDENCE_CHARS] + "..."
        # Identifier derived from (category, url, param) — Finding has no id field.
        fid = f"{f.category}|{f.url}|{f.param or ''}"
        out.append({
            "id": fid,
            "name": f.name,
            "category": f.category,
            "owasp": (f.owasp or "").strip() or owasp_code_for(f.category),
            "severity": label_for(score),
            "score": round(score, 1),
            "url": f.url,
            "method": f.method,
            "param": f.param,
            "confidence": round(float(f.confidence or 0.0), 2),
            "evidence": evidence,
        })
    return out


def _build_global_prompt(
    findings: list[Finding],
    target_url: str,
) -> str:
    """Prompt that asks the model for an exec summary + global remediation."""
    summary = severity_summary(findings)
    severities = ", ".join(
        f"{k}: {summary[k]}" for k in ("Critical", "High", "Medium", "Low", "Info")
    )
    payload = {
        "target": target_url,
        "totals": {"all": len(findings), **{k: summary[k] for k in summary}},
        "findings": _serialize_findings(findings[:MAX_FINDINGS_FOR_GLOBAL]),
    }
    return (
        "You are a senior application-security consultant. "
        "Write the executive summary and global remediation guidance for a "
        "vulnerability assessment of the target below.\n"
        "Severity totals: " + severities + "\n\n"
        "Findings (JSON):\n"
        f"{json.dumps(payload, indent=2)}\n\n"
        "Return a STRICT JSON object with exactly these keys:\n"
        '  "executive_summary": 2-4 sentence non-technical business summary of '
        'the risk profile.\n'
        '  "remediation_notes": markdown-formatted, prioritised, actionable '
        'remediation guidance (input validation, auth, segmentation, etc.).\n'
        'No prose outside the JSON. No markdown fences.\n'
    )


def _build_finding_prompt(f: Finding) -> str:
    """Prompt asking for one Finding's remediation advice."""
    score = score_finding(f)
    fid = f"{f.category}|{f.url}|{f.param or ''}"  # echoed in payload
    payload = {
        "id": fid,
        "name": f.name,
        "category": f.category,
        "owasp": (f.owasp or "").strip() or owasp_code_for(f.category),
        "severity": label_for(score),
        "score": round(score, 1),
        "url": f.url,
        "method": f.method,
        "param": f.param,
        "confidence": float(f.confidence or 0.0),
        "evidence": (f.evidence or "")[:MAX_EVIDENCE_CHARS],
    }
    return (
        "You are an application-security consultant. Write a concise, "
        "prioritised remediation paragraph for the following vulnerability "
        "finding.\n\n"
        f"Finding (JSON):\n{json.dumps(payload, indent=2)}\n\n"
        "Return STRICT JSON with keys:\n"
        '  "remediation": 1-3 sentences of concrete, actionable guidance '
        'specific to this finding\'s category, parameter, and evidence.\n'
        '  "rationale": 1-2 sentences explaining WHY this matters and the '
        'attack scenario it enables.\n'
        "No prose outside the JSON. No markdown fences.\n"
    )


def _safe_parse_json(text: str) -> Optional[dict]:
    """Strip code fences, then json.loads; return None on failure."""
    cleaned = strip_code_fence(text or "")
    try:
        data = json.loads(cleaned)
    except (ValueError, TypeError) as exc:
        logger.warning("AI returned invalid JSON: %s; raw=%r", exc, (text or "")[:300])
        return None
    if not isinstance(data, dict):
        logger.warning("AI returned non-object JSON (type=%s)", type(data).__name__)
        return None
    return data


def _generate_global(provider: AIProvider, findings: list[Finding], target_url: str) -> tuple[str, str]:
    """Return (exec_summary, remediation_notes); both may be empty on failure."""
    if not findings:
        return (
            "No vulnerabilities were detected during the scan.",
            "Continue periodic scanning and keep security headers up to date.",
        )
    prompt = _build_global_prompt(findings, target_url)
    try:
        text = provider.complete(prompt, json_mode=True, temperature=0.2)
    except Exception as exc:
        logger.warning("AI global generation failed: %s", exc)
        return ("", "")
    data = _safe_parse_json(text) or {}
    summary = (data.get("executive_summary") or "").strip()
    remediation = (data.get("remediation_notes") or "").strip()
    return summary, remediation


def _annotate_finding(provider: AIProvider, f: Finding) -> None:
    """Mutate ``f`` in-place, attaching AI remediation to ``f.raw``."""
    prompt = _build_finding_prompt(f)
    fid = f"{f.category}|{f.url}|{f.param or ''}"
    try:
        text = provider.complete(prompt, json_mode=True, temperature=0.2)
    except Exception as exc:
        logger.warning("AI per-finding generation failed for %s: %s", fid, exc)
        return
    data = _safe_parse_json(text) or {}
    remediation = (data.get("remediation") or "").strip()
    rationale = (data.get("rationale") or "").strip()
    raw = dict(f.raw or {})
    if remediation:
        raw["ai_remediation"] = remediation
    if rationale:
        raw["ai_rationale"] = rationale
    if remediation or rationale:
        # Use object.__setattr__ to avoid dataclass frozen-field errors if any.
        f.raw = raw


def augment_report(
    findings: list[Finding],
    target_url: str,
    provider: Optional[AIProvider],
) -> ReportContext:
    """Return a populated :class:`ReportContext`.

    If ``provider`` is ``None``, returns an empty context — callers can still
    render the report using only the deterministic data.
    """
    if provider is None:
        return ReportContext(target_url=target_url)
    exec_summary, remediation_notes = _generate_global(provider, findings, target_url)
    return ReportContext(
        target_url=target_url,
        exec_summary=exec_summary,
        remediation_notes=remediation_notes,
        ai_provider=provider.name,
    )


def annotate_findings(
    findings: list[Finding],
    provider: Optional[AIProvider],
) -> list[Finding]:
    """Return findings with ``raw["ai_remediation"]`` and ``raw["ai_rationale"]``
    populated when AI is available. Findings are mutated in place AND returned
    for fluent use.
    """
    if provider is None:
        return findings
    for f in findings:
        _annotate_finding(provider, f)
    return findings
