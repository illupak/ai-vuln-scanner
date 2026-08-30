"""Detection engine: orchestrates registered detectors over a set of endpoints.

Reads endpoint JSON produced by the orchestrator (crawl + ffuf), runs every
registered detector against each endpoint, deduplicates findings by
(category, endpoint.url, param), and writes findings.json in the standard
shape that downstream consumers (AI analyzer, report writers) expect.
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path

from src.config import Settings, load_settings
from src.detectors.base import Detector
from src.detectors.registry import build_detectors
from src.models import Endpoint
from src.orchestrator import ENDPOINTS_SCHEMA_VERSION, load_endpoints
from src.vuln_models import Finding

log = logging.getLogger(__name__)


def run_detection(
    endpoints: list[Endpoint],
    settings: Settings | None = None,
    categories: list[str] | None = None,
) -> list[Finding]:
    """Run every detector against every endpoint and return all findings."""
    settings = settings or load_settings()
    detectors: dict[str, Detector] = build_detectors(settings, categories=categories)
    findings: list[Finding] = []

    # Load-control budget: probing every discovered endpoint can crash fragile
    # targets (e.g. a small Node app hit with UNION probes on 10k URLs).
    # 0 = unlimited (default); otherwise only the first N endpoints are scanned.
    cap = settings.max_detect_endpoints
    scanned = endpoints if cap <= 0 else endpoints[:cap]
    if cap > 0 and len(endpoints) > cap:
        log.warning(
            "max_detect_endpoints=%d: scanning %d of %d discovered endpoints "
            "(raise MAX_DETECT_ENDPOINTS or --max-endpoints to scan more)",
            cap, len(scanned), len(endpoints),
        )

    for ep in scanned:
        for det in detectors.values():
            try:
                found = det.scan(ep)
            except Exception as exc:  # pragma: no cover - defensive
                # A buggy detector must not crash the whole scan.
                # Surface the failure as a diagnostic finding so it shows up
                # in the report instead of being silently lost.
                findings.append(Finding(
                    name=det.name,
                    category=det.category,
                    url=ep.url,
                    method=ep.method,
                    param="",
                    confidence=0.0,
                    description=f"Detector '{det.name}' raised: {exc}",
                    evidence="",
                    detector=det.name,
                    raw={"error": str(exc)},
                ))
                # Surface the detector failure under its OWASP code too.
                from src.owasp import owasp_code_for
                findings[-1].owasp = owasp_code_for(det.category)
                found = []
            findings.extend(found)
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep the highest-confidence Finding per (category, url, param)."""
    by_key: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.category, f.url, f.param)
        existing = by_key.get(key)
        if existing is None or f.confidence > existing.confidence:
            by_key[key] = f
    return _aggregate_server(list(by_key.values()))


def _aggregate_server(findings: list[Finding]) -> list[Finding]:
    """Merge server-level findings that fired identically on many endpoints.

    A missing security header (or a CORS wildcard, or a Server banner) is
    ONE issue at the server level, not N issues. Detectors mark such
    findings with ``raw["scope"] == "server"`` and a stable ``raw["sig"]``;
    we collapse every finding sharing (category, sig) into a single one that
    carries the full affected-endpoint list. This is the manual-pentest
    lesson from the S19 comparison: 54 of 63 tool findings were the same
    three server-level issues repeated per endpoint.
    """
    groups: dict[tuple, list[Finding]] = {}
    standalone: list[Finding] = []
    for f in findings:
        if f.raw.get("scope") == "server" and f.raw.get("sig"):
            groups.setdefault((f.category, f.raw["sig"]), []).append(f)
        else:
            standalone.append(f)
    merged: list[Finding] = []
    for (cat, sig), group in groups.items():
        rep = max(group, key=lambda f: f.confidence)
        urls = sorted({f.url for f in group})
        rep.raw["affected_endpoints"] = urls
        rep.raw["endpoint_count"] = len(urls)
        if len(urls) > 1:
            rep.description += (
                f" Server-level issue: affects {len(urls)} endpoints"
                f" (first: {urls[0]})."
            )
        merged.append(rep)
    return standalone + merged


def run_detection_from_file(
    endpoints_path: str | Path,
    out_path: str | Path,
    settings: Settings | None = None,
    categories: list[str] | None = None,
) -> dict:
    """End-to-end: load endpoints, detect, write findings.json.

    Returns the report dict that was written.
    """
    endpoints = load_endpoints(endpoints_path)
    findings = run_detection(endpoints, settings=settings, categories=categories)
    report = {
        "schema_version": "1.0",
        "endpoints_schema_version": ENDPOINTS_SCHEMA_VERSION,
        "endpoint_count": len(endpoints),
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    Path(out_path).write_text(json.dumps(report, indent=2, default=str))
    return report


def summarize(report: dict) -> str:
    """One-line human summary of a detection report."""
    by_cat: dict[str, int] = {}
    for f in report.get("findings", []):
        by_cat[f.get("category", "?")] = by_cat.get(f.get("category", "?"), 0) + 1
    if not by_cat:
        return f"{report['endpoint_count']} endpoints, 0 vulnerabilities."
    parts = ", ".join(f"{cat}={n}" for cat, n in sorted(by_cat.items()))
    return (
        f"{report['endpoint_count']} endpoints, "
        f"{report['finding_count']} findings: {parts}"
    )