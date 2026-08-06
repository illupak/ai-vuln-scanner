"""End-to-end pipeline orchestration.

Composes crawl -> detect -> AI analyze -> report into a single call used by
the ``scan full`` CLI command and any library caller that wants the whole
flow. The pipeline is intentionally linear; each stage's output is the next
stage's input.

Public entry point:
  :func:`run_full_scan` — runs everything end-to-end and writes
    ``endpoints.json``, ``findings.json``, ``report.md`` and ``report.pdf``
    under ``output_dir``. Returns a :class:`PipelineResult` summary.

Subcommands (used by ``scan --stage`` and ``report``):
  :func:`run_crawl_stage`
  :func:`run_detect_stage`
  :func:`run_report_stage`
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from src.ai_analyzer import analyze_finding
from src.ai_providers.base import AIProvider
from src.ai_providers.registry import get_provider
from src.ai_report_writer import annotate_findings, augment_report
from src.config import Settings, load_settings
from src.detection_engine import (
    run_detection,
    run_detection_from_file,
)
from src.orchestrator import CrawlOrchestrator, load_endpoints
from src.scope import Scope
from src.report_md import write_markdown_report
from src.report_pdf import generate_pdf
from src.vuln_models import Finding

logger = logging.getLogger(__name__)

ENDPOINTS_FILENAME = "endpoints.json"
FINDINGS_FILENAME = "findings.json"
REPORT_MD_FILENAME = "report.md"
REPORT_PDF_FILENAME = "report.pdf"

# Friendly re-export for tests that load previously-saved endpoints.
load_results = load_endpoints


def _default_output_dir() -> Path:
    """Default location for scan artefacts under the user's home."""
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path.home() / ".ai-vuln-scan" / f"scan-{stamp}"


@dataclass
class PipelineResult:
    """Summary of a full scan, returned by :func:`run_full_scan`."""

    output_dir: Path
    endpoints_path: Path
    findings_path: Path
    report_md_path: Path
    report_pdf_path: Path
    endpoint_count: int
    finding_count: int
    ai_provider_name: str = ""
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "output_dir": str(self.output_dir),
            "endpoints_path": str(self.endpoints_path),
            "findings_path": str(self.findings_path),
            "report_md_path": str(self.report_md_path),
            "report_pdf_path": str(self.report_pdf_path),
            "endpoint_count": self.endpoint_count,
            "finding_count": self.finding_count,
            "ai_provider_name": self.ai_provider_name,
        }


def _write_endpoints(
    orchestrator: CrawlOrchestrator,
    endpoints: list,
    out_path: Path,
) -> None:
    orchestrator.save_results(endpoints, out_path)


def _load_findings(findings_path: str | Path) -> list[Finding]:
    """Load findings written by ``run_detection_from_file`` back into models."""
    raw = json.loads(Path(findings_path).read_text())
    items = raw.get("findings", []) if isinstance(raw, dict) else raw
    return [Finding.from_dict(item) for item in items]


def _resolve_provider(settings: Settings, provider: AIProvider | None) -> AIProvider | None:
    """Pick the provider to use: explicit arg wins, otherwise factory."""
    if provider is not None:
        return provider
    return get_provider(settings)


def run_crawl_stage(
    target_url: str,
    settings: Settings,
    output_dir: str | Path,
    *,
    use_ffuf: bool = False,
    wordlist: str | None = None,
    scope: Scope | None = None,
) -> tuple[list, Path]:
    """Crawl + ffuf and write endpoints.json. Returns (endpoints, path)."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    orch = CrawlOrchestrator(settings, scope=scope)
    endpoints = orch.run(target_url, use_ffuf=use_ffuf, wordlist=wordlist)
    path = out / ENDPOINTS_FILENAME
    _write_endpoints(orch, endpoints, path)
    return endpoints, path


def run_detect_stage(
    endpoints_path: str | Path,
    output_dir: str | Path,
    settings: Settings | None = None,
    *,
    categories: list[str] | None = None,
) -> tuple[Path, dict]:
    """Run detection against an existing endpoints.json. Returns (findings.json path, report)."""
    settings = settings or load_settings()
    findings_path = Path(output_dir) / FINDINGS_FILENAME
    findings_path.parent.mkdir(parents=True, exist_ok=True)
    report = run_detection_from_file(
        endpoints_path,
        findings_path,
        settings=settings,
        categories=categories,
    )
    return findings_path, report


def run_report_stage(
    findings_path: str | Path,
    output_dir: str | Path,
    settings: Settings,
    *,
    target_url: str = "",
    provider: AIProvider | None = None,
    write_pdf: bool = True,
) -> tuple[Path, Path]:
    """Generate Markdown + PDF reports from findings.json.

    Returns (report.md path, report.pdf path).
    """
    findings = _load_findings(findings_path)
    resolved = _resolve_provider(settings, provider)
    if resolved is not None:
        annotate_findings(findings, resolved)
    ctx = augment_report(findings, target_url or "unknown", resolved)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / REPORT_MD_FILENAME
    write_markdown_report(findings, str(md_path), ctx)
    pdf_path = out / REPORT_PDF_FILENAME
    if write_pdf:
        generate_pdf(findings, str(pdf_path), ctx)
    else:
        # Touch the path so the caller can still locate it predictably.
        pdf_path.write_bytes(b"")
    return md_path, pdf_path


def run_full_scan(
    target_url: str,
    settings: Settings | None = None,
    output_dir: str | Path | None = None,
    *,
    provider: AIProvider | None = None,
    use_ffuf: bool = False,
    wordlist: str | None = None,
    write_pdf: bool = True,
    run_analyzer: bool = True,
    scope: Scope | None = None,
) -> PipelineResult:
    """Run crawl -> detect -> (AI analysis) -> report and write all artefacts.

    Args:
        target_url: Already-validated target URL.
        settings: Loaded settings; ``load_settings()`` if omitted.
        output_dir: Where to write artefacts (default: ``~/.ai-vuln-scan/scan-<timestamp>``).
        provider: Explicit AI provider (skips factory resolution).
        use_ffuf: Run ffuf content discovery in the crawl stage.
        wordlist: Path to a ffuf wordlist (required if ``use_ffuf`` is True).
        write_pdf: Generate the PDF report (default True).
        run_analyzer: Run the AI false-positive reducer on each finding (default True).

    Returns a :class:`PipelineResult` summarising the run.
    """
    settings = settings or load_settings()
    out_dir = Path(output_dir) if output_dir else _default_output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Crawl.
    endpoints, endpoints_path = run_crawl_stage(
        target_url, settings, out_dir, use_ffuf=use_ffuf, wordlist=wordlist,
        scope=scope,
    )

    # 2. Detect.
    findings_path, report = run_detect_stage(
        endpoints_path, out_dir, settings=settings,
    )
    findings = _load_findings(findings_path)

    # 3. AI analysis (per-finding FP reduction). Persist updated findings back to disk.
    resolved = _resolve_provider(settings, provider)
    ai_name = ""
    if resolved is not None and run_analyzer and findings:
        ai_name = resolved.name
        try:
            for f in findings:
                try:
                    analyze_finding(resolved, f)
                except Exception as exc:  # per-finding failures must not abort the scan
                    logger.warning("AI analyze failed for %s: %s", f.name, exc)
            # Re-serialise with AI annotations.
            Path(findings_path).write_text(json.dumps({
                **report,
                "ai_provider": resolved.name,
                "findings": [f.to_dict() for f in findings],
            }, indent=2, default=str))
        except Exception as exc:
            logger.warning("AI analyzer stage aborted: %s", exc)
            ai_name = ""

    # 4. Report (Markdown + PDF).
    annotate_findings(findings, resolved)
    ctx = augment_report(findings, target_url, resolved)
    md_path = out_dir / REPORT_MD_FILENAME
    write_markdown_report(findings, str(md_path), ctx)
    pdf_path = out_dir / REPORT_PDF_FILENAME
    if write_pdf:
        generate_pdf(findings, str(pdf_path), ctx)
    else:
        pdf_path.write_bytes(b"")

    return PipelineResult(
        output_dir=out_dir,
        endpoints_path=endpoints_path,
        findings_path=findings_path,
        report_md_path=md_path,
        report_pdf_path=pdf_path,
        endpoint_count=len(endpoints),
        finding_count=len(findings),
        ai_provider_name=ai_name,
        findings=findings,
    )
