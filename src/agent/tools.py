"""Tool registry: the agent's hands.

Every tool is a function ``(state, params) -> ToolResult``. Tools mutate the
state only through the documented ``AgentState`` methods, so the loop always
has a consistent view. Each execution is recorded in ``probe_history`` —
the agent's audit trail, persisted as ``agent_trace.json``.

Tools:
- ``detect``        — run (a subset of) the detectors over (a subset of) the
                      endpoints. This is the agent's primary probe action.
- ``add_endpoints`` — inject explicit routes (manual endpoints) when the
                      crawled surface is missing them (SPA/React lesson).
- ``verify``        — the evidence gate: replay the originating detector
                      against the finding's endpoint and mark it verified
                      only if the same-signature finding reproduces.
- ``report``        — write findings.json + markdown/PDF report + trace.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from src.config import Settings
from src.detection_engine import run_detection
from src.detectors.registry import build_detectors
from src.models import DiscoverySource, Endpoint
from src.vuln_models import Finding

from src.agent.state import AgentState, finding_key, looks_like_auth

logger = logging.getLogger(__name__)

FINDINGS_FILENAME = "findings.json"
TRACE_FILENAME = "agent_trace.json"


@dataclass
class ToolResult:
    """Outcome of one tool execution."""

    action: str
    ok: bool = True
    summary: str = ""
    detail: dict[str, Any] = field(default_factory=dict)
    new_findings: int = 0


def _endpoint_subset(state: AgentState, spec: str | list[str]) -> list[Endpoint]:
    """Resolve the ``endpoints`` param: "all" | "auth" | "sweep" | [urls]."""
    if isinstance(spec, list):
        return [ep for ep in state.endpoints if ep.url in spec]
    if spec == "auth":
        return state.auth_endpoints()
    if spec == "sweep":
        return [ep for ep in state.endpoints if ep.url not in state.swept_urls]
    return list(state.endpoints)  # "all" / anything unknown = all


def _manual_endpoints(target_url: str, routes: list[str]) -> list[Endpoint]:
    """Build MANUAL-sourced Endpoints from route strings (absolute or path)."""
    from src.pipeline import _build_manual_endpoints

    return _build_manual_endpoints(target_url, routes)


def tool_detect(state: AgentState, params: dict[str, Any]) -> ToolResult:
    """Run detectors over an endpoint subset and merge new findings in."""
    categories = params.get("categories") or None  # None = all registered
    spec = params.get("endpoints", "all")
    subset = _endpoint_subset(state, spec)
    if not subset:
        return ToolResult(
            "detect", ok=False,
            summary=f"no endpoints matched spec {spec!r}",
            detail={"endpoints": spec},
        )

    findings = run_detection(subset, settings=state.settings, categories=categories)
    added = state.merge_findings(findings)

    # Bookkeeping so the same probe is not blindly re-run next iteration.
    if spec in ("all", "sweep") or isinstance(spec, list):
        state.swept_urls.update(ep.url for ep in subset)
    if spec == "auth":
        state.auth_probed_urls.update(ep.url for ep in subset)

    ran = sorted({f.category for f in findings} or
                 (categories or ["all"]))
    detail = {
        "endpoints": spec,
        "endpoints_scanned": len(subset),
        "categories": ran,
        "total_findings": len(findings),
    }
    summary = (
        f"detected {len(findings)} candidate finding(s) across "
        f"{len(subset)} endpoint(s); {added} new"
    )
    return ToolResult("detect", summary=summary, detail=detail,
                      new_findings=added)


def tool_add_endpoints(state: AgentState, params: dict[str, Any]) -> ToolResult:
    """Inject explicit routes into the endpoint set (manual endpoints)."""
    routes = [r.strip() for r in params.get("routes", []) if r.strip()]
    if not routes:
        return ToolResult("add_endpoints", ok=False,
                          summary="no routes provided")
    eps = _manual_endpoints(state.target_url, routes)
    added = state.add_endpoints(eps)
    if added:
        state.auth_routes_added = True
    detail = {"routes": routes, "added": added}
    summary = f"added {added} manual endpoint(s) from {len(routes)} route(s)"
    return ToolResult("add_endpoints", summary=summary, detail=detail,
                      new_findings=0)


def tool_verify(state: AgentState, params: dict[str, Any]) -> ToolResult:
    """Evidence gate: replay the originating detector on the finding's
    endpoint and mark ``raw["verified"]`` only when the same-signature
    finding reproduces. Unreproducible findings are flagged, not dropped —
    the report shows them as unverified candidates."""
    keys: list[tuple[str, str, str]] | None = params.get("keys")
    targets = state.unchecked_findings()
    if keys is not None:
        wanted = {tuple(k) for k in keys}
        targets = [f for f in targets if finding_key(f) in wanted]
    if not targets:
        return ToolResult("verify", summary="no unverified findings to check",
                          detail={"checked": 0})

    settings = state.settings
    checked = verified = 0

    # Replay by ORIGINATING detector (f.detector), not category: detectors
    # may emit findings under a different category than their own (e.g. the
    # broken-auth detector's login-SQLi finding is categorized "sqli"), and
    # the gate must replay the detector that actually produced the finding.
    by_detector: dict[str, list[Finding]] = {}
    for f in targets:
        by_detector.setdefault(f.detector or f.category, []).append(f)
    # Findings carry the detector CLASS name (e.g. "AuthBrokenDetector");
    # index by both class name and display name for robustness.
    detectors_by_name: dict[str, Any] = {}
    for d in build_detectors(settings).values():
        detectors_by_name[d.__class__.__name__] = d
        detectors_by_name.setdefault(d.name, d)

    for det_name, group in by_detector.items():
        det = detectors_by_name.get(det_name)
        if det is None:
            # Fall back to the category's detector (defensive).
            try:
                det = build_detectors(settings, categories=[group[0].category])[
                    group[0].category
                ]
            except Exception:  # noqa: BLE001 - unknown detector
                for f in group:
                    f.raw["verified_checked"] = True
                    f.raw["verified"] = False
                    f.raw["verification"] = (
                        f"originating detector {det_name!r} unavailable"
                    )
                continue
        for f in group:
            # Detectors can probe paths they construct themselves (e.g.
            # /rest/admin/application-version) that never appeared in the
            # crawl; replay against the finding's own URL in that case.
            ep = state.endpoint_by_url(f.url)
            if ep is None:
                ep = Endpoint(
                    url=f.url,
                    method=f.method or "GET",
                    source=DiscoverySource.MANUAL,
                    params=[],
                )
            f.raw["verified_checked"] = True
            try:
                reproduced = det.scan(ep)
            except Exception as exc:  # defensive: verification must not crash
                logger.warning("verify replay failed for %s: %s", f.name, exc)
                reproduced = []
            same_sig = [
                r for r in reproduced
                if r.category == f.category and r.url == f.url
                and r.param == f.param and r.confidence > 0
            ]
            checked += 1
            if same_sig:
                f.raw["verified"] = True
                f.raw["verification"] = (
                    f"evidence replay: {det.name} reproduced the finding "
                    f"(confidence {max(r.confidence for r in same_sig):.2f})"
                )
                verified += 1
            else:
                f.raw["verified"] = False
                f.raw["verification"] = (
                    "evidence replay did NOT reproduce the finding"
                )

    detail = {"checked": checked, "verified": verified,
              "unverified": checked - verified}
    summary = f"evidence gate: {verified}/{checked} findings reproduced"
    return ToolResult("verify", summary=summary, detail=detail,
                      new_findings=0)


def tool_report(state: AgentState, params: dict[str, Any]) -> ToolResult:
    """Persist findings.json + agent_trace.json, then render markdown/PDF."""
    from src.pipeline import run_report_stage

    out_dir = Path(params.get("output_dir") or ".")
    out_dir.mkdir(parents=True, exist_ok=True)

    findings_path = out_dir / FINDINGS_FILENAME
    findings_path.write_text(json.dumps({
        "schema_version": "1.0",
        "agent": "ai-vuln-scanner agentic loop",
        "target": state.target_url,
        "iterations": state.iteration,
        "endpoint_count": len(state.endpoints),
        "finding_count": len(state.findings),
        "findings": [f.to_dict() for f in state.findings],
    }, indent=2, default=str))

    trace_path = out_dir / TRACE_FILENAME
    trace_path.write_text(json.dumps({
        "schema_version": "1.0",
        "target": state.target_url,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "state": state.to_dict(),
    }, indent=2, default=str))

    md_path, pdf_path = run_report_stage(
        findings_path, out_dir, state.settings,
        target_url=state.target_url,
        provider=params.get("provider"),
        write_pdf=bool(params.get("write_pdf", True)),
    )

    verified = sum(1 for f in state.findings if f.raw.get("verified"))
    detail = {
        "findings_path": str(findings_path),
        "trace_path": str(trace_path),
        "report_md": str(md_path),
        "report_pdf": str(pdf_path),
        "findings": len(state.findings),
        "verified": verified,
    }
    summary = (
        f"report written: {len(state.findings)} findings "
        f"({verified} verified) -> {md_path}"
    )
    return ToolResult("report", summary=summary, detail=detail)


class ToolRegistry:
    """Name -> callable mapping of the agent's tools."""

    def __init__(self) -> None:
        self._tools: dict[str, Callable[[AgentState, dict], ToolResult]] = {
            "detect": tool_detect,
            "add_endpoints": tool_add_endpoints,
            "verify": tool_verify,
            "report": tool_report,
        }

    def names(self) -> list[str]:
        return sorted(self._tools)

    def execute(self, action, state: AgentState) -> ToolResult:
        """Run one action, recording it in the probe history."""
        fn = self._tools.get(action.action)
        if fn is None:
            raise ValueError(f"unknown tool: {action.action!r}")
        result = fn(state, action.params)
        state.record(
            action.action, action.params, action.reasoning,
            result.summary, result.new_findings,
        )
        return result
