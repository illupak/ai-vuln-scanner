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
from src.cache import CacheMissError, ScanCache, ScanKey
from src.config import Settings, load_settings
from src.detection_engine import (
    run_detection,
    run_detection_from_file,
)
from src.logging_setup import audit
from src.models import DiscoverySource, Endpoint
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


def _scan_key(
    target_url: str,
    use_ffuf: bool = False,
    scope: Scope | None = None,
) -> ScanKey:
    """Deterministic cache identity for a scan run."""
    if scope is None:
        return ScanKey(target_url, use_ffuf=use_ffuf)
    return ScanKey(
        target_url,
        use_ffuf=use_ffuf,
        scope_allow=scope.allowed_hosts,
        scope_deny=scope.deny_patterns,
    )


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


def _write_endpoints_payload(endpoints: list, out_path: Path) -> None:
    """Write endpoints.json in the same wrapped format as save_results.

    Accepts Endpoint objects or plain dicts.
    """
    items = [e.to_dict() if hasattr(e, "to_dict") else e for e in endpoints]
    out_path.write_text(json.dumps({
        "schema_version": "1.0",
        "endpoint_count": len(items),
        "endpoints": items,
    }, indent=2, default=str))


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


def _build_manual_endpoints(target_url: str,
                            manual: list[str]) -> list[Endpoint]:
    """Turn user-supplied routes into MANUAL-sourced Endpoints.

    Accepts absolute URLs or path-only routes (e.g. ``/rest/products/search?q=``).
    Parameters are inferred from the query string so the detectors probe them.
    """
    from urllib.parse import parse_qs, urlsplit, urlunsplit

    base = urlsplit(target_url if "://" in target_url else f"http://{target_url}")
    built: list[Endpoint] = []
    for route in manual:
        raw = route.strip()
        if not raw:
            continue
        if "://" not in raw:
            # inherit scheme + host from the target; keep the route's own path/query
            raw = urlunsplit((base.scheme, base.netloc, raw, "", "")) if raw.startswith("/") \
                else urlunsplit((base.scheme, base.netloc, "/" + raw, "", ""))
        params = list(parse_qs(urlsplit(raw).query, keep_blank_values=True).keys())
        built.append(Endpoint(url=raw, source=DiscoverySource.MANUAL, params=params))
    return built


def run_crawl_stage(
    target_url: str,
    settings: Settings,
    output_dir: str | Path,
    *,
    use_ffuf: bool = False,
    wordlist: str | None = None,
    manual_endpoints: list[str] | None = None,
    scope: Scope | None = None,
    offline: bool = False,
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
) -> tuple[list[Endpoint], Path]:
    """Crawl + ffuf and write endpoints.json. Returns (endpoints, path).

    When ``manual_endpoints`` is provided, the crawl is skipped entirely and
    those routes are used in their place (source=manual) — the way to scan
    SPA/React targets whose API surface is invisible to link-crawling.

    When ``offline`` is True no network activity happens: endpoints are
    replayed from the cache (a :class:`CacheMissError` is raised on a miss).
    Otherwise a live crawl runs and, when ``use_cache``, the result is
    written to the cache for later offline replay.
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / ENDPOINTS_FILENAME
    key = _scan_key(target_url, use_ffuf, scope)
    cache = ScanCache(cache_dir) if (offline or use_cache) else None

    if offline:
        if cache is None or not cache.has_endpoints(key):
            raise CacheMissError(
                f"no cached endpoints for {target_url} "
                f"(key {key.digest()[:8]}) — run an online scan first"
            )
        cached = cache.load_endpoints(key) or []
        endpoints = [Endpoint.from_dict(item) for item in cached]
        _write_endpoints_payload(cached, path)
        audit("crawl.offline_replay", target=target_url, endpoint_count=len(endpoints))
        return endpoints, path

    if manual_endpoints:
        endpoints = _build_manual_endpoints(target_url, manual_endpoints)
        _write_endpoints_payload(endpoints, path)
        audit("crawl.manual", target=target_url, endpoint_count=len(endpoints))
        return endpoints, path

    orch = CrawlOrchestrator(settings, scope=scope)
    endpoints = orch.run(target_url, use_ffuf=use_ffuf, wordlist=wordlist)
    _write_endpoints(orch, endpoints, path)
    if cache is not None:
        cache.save(key, endpoints, [], extra_meta={"source": "crawl_stage"})
    audit("crawl.complete", target=target_url,
          endpoint_count=len(endpoints), use_ffuf=use_ffuf)
    return endpoints, path


def run_detect_stage(
    endpoints_path: str | Path,
    output_dir: str | Path,
    settings: Settings | None = None,
    *,
    categories: list[str] | None = None,
    offline: bool = False,
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
    target_url: str | None = None,
    use_ffuf: bool = False,
    scope: Scope | None = None,
) -> tuple[Path, dict]:
    """Run detection against an existing endpoints.json. Returns (findings.json path, report).

    In ``offline`` mode, cached findings are replayed instead of re-running
    detection against the network — requires ``target_url`` (and any scope)
    so the cache key can be derived. ``use_cache`` writes the freshly-found
    findings back to the cache for later replay.
    """
    settings = settings or load_settings()
    findings_path = Path(output_dir) / FINDINGS_FILENAME
    findings_path.parent.mkdir(parents=True, exist_ok=True)
    cache = ScanCache(cache_dir) if (offline or use_cache) else None
    key = _scan_key(target_url, use_ffuf, scope) if target_url else None

    if offline:
        if key is None or cache is None or not cache.has(key):
            raise CacheMissError(
                "offline detect requires a matching cached scan "
                "(target_url must be provided so the cache key can be derived)"
            )
        findings = cache.load_findings(key) or []
        findings_path.write_text(json.dumps({
            "schema_version": "1.0",
            "endpoint_count": len(cache.load_endpoints(key) or []),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }, indent=2, default=str))
        audit("detect.offline_replay", target=target_url or "",
              finding_count=len(findings))
        return findings_path, {
            "schema_version": "1.0",
            "endpoint_count": len(cache.load_endpoints(key) or []),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    report = run_detection_from_file(
        endpoints_path,
        findings_path,
        settings=settings,
        categories=categories,
    )
    if cache is not None and key is not None:
        items = report.get("findings", [])
        findings = [Finding.from_dict(i) for i in items]
        try:
            cache.save(key, load_endpoints(endpoints_path), findings,
                       extra_meta={"source": "detect_stage"})
        except Exception as exc:  # cache write failures must not fail the scan
            logger.warning("cache write failed: %s", exc)
    audit("detect.complete", target=target_url or "",
          finding_count=len(report.get("findings", [])))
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
    manual_endpoints: list[str] | None = None,
    write_pdf: bool = True,
    run_analyzer: bool = True,
    scope: Scope | None = None,
    offline: bool = False,
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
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
        offline: Replay endpoints + findings from the cache — no network
            activity (no crawl, no detection, no AI provider calls). Raises
            :class:`CacheMissError` if no cache entry matches the inputs.
        use_cache: Write the scan's endpoints + findings to the cache for
            later offline replay (default True).
        cache_dir: Override the cache root (default ``~/.ai-vuln-scan/cache``).

    Returns a :class:`PipelineResult` summarising the run.
    """
    settings = settings or load_settings()
    out_dir = Path(output_dir) if output_dir else _default_output_dir()
    out_dir.mkdir(parents=True, exist_ok=True)

    audit("scan.start", target=target_url, offline=offline,
          use_ffuf=use_ffuf, use_cache=use_cache)

    # 1. Crawl (skipped in offline mode — endpoints replayed from cache).
    endpoints, endpoints_path = run_crawl_stage(
        target_url, settings, out_dir, use_ffuf=use_ffuf, wordlist=wordlist,
        manual_endpoints=manual_endpoints,
        scope=scope, offline=offline, use_cache=use_cache, cache_dir=cache_dir,
    )

    # 2. Detect (skipped in offline mode — findings replayed from cache).
    findings_path, report = run_detect_stage(
        endpoints_path, out_dir, settings=settings,
        offline=offline, use_cache=use_cache, cache_dir=cache_dir,
        target_url=target_url, use_ffuf=use_ffuf, scope=scope,
    )
    findings = _load_findings(findings_path)

    # 3. AI analysis (per-finding FP reduction). Persist updated findings back to disk.
    #    Offline mode never talks to a provider — replay is fully local.
    resolved = _resolve_provider(settings, provider) if not offline else None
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

    audit("scan.complete", target=target_url, offline=offline,
          endpoint_count=len(endpoints), finding_count=len(findings),
          ai_provider=ai_name)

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
