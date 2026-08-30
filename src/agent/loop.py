"""The agentic loop: crawl -> plan -> act -> observe -> repeat -> report.

:func:`run_agentic_scan` is the agent's entry point (also wired as the
``agent`` CLI subcommand). It replaces the linear ``scan`` pipeline with an
iterative loop:

    state = crawl(target)                      # recon
    while planner has a next action:
        action  = planner.next_action(state)   # plan (LLM or heuristic)
        if action is stop: break
        result  = tools.execute(action, state) # act (detect / add / verify)
        observe: findings merged, history appended
    tools.execute(report)                      # findings.json + trace + report

The run writes ``agent_trace.json`` — the full decision trail (every action,
its reasoning, and its outcome) — which doubles as the audit artifact.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.config import Settings
from src.models import Endpoint
from src.vuln_models import Finding
from src.agent.planner import HeuristicPlanner, build_planner
from src.agent.state import AgentAction, AgentState
from src.agent.tools import TRACE_FILENAME, ToolRegistry

logger = logging.getLogger(__name__)


@dataclass
class AgentResult:
    """What the agent produced in one run."""

    target_url: str
    output_dir: Path
    iterations: int
    endpoint_count: int
    finding_count: int
    verified_count: int
    probe_history: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    trace_path: Path | None = None
    report_path: Path | None = None

    def summary(self) -> str:
        return (
            f"[AGENT] run finished: {self.iterations} iteration(s), "
            f"{self.endpoint_count} endpoint(s), {self.finding_count} "
            f"finding(s) ({self.verified_count} verified), "
            f"trace -> {self.trace_path}"
        )


def _print_trace_entry(entry: dict[str, Any]) -> None:
    it = entry.get("iteration", 0)
    action = entry.get("action", "?")
    reasoning = (entry.get("reasoning") or "").strip()
    result = (entry.get("result") or "").strip()
    print(f"[AGENT] iter {it} :: {action}")
    if reasoning:
        print(f"  plan: {reasoning}")
    if result:
        print(f"  done: {result}")


def run_agentic_scan(
    target_url: str,
    settings: Settings,
    output_dir: str | Path,
    *,
    max_iterations: int = 5,
    planner_name: str = "auto",
    provider: Any = None,
    manual_endpoints: list[str] | None = None,
    use_ffuf: bool = False,
    wordlist: str | None = None,
    ffuf_delay: int | None = None,
    ffuf_threads: int | None = None,
    max_endpoints: int = 0,
    use_cache: bool = True,
    cache_dir: str | None = None,
    write_pdf: bool = True,
    run_analyzer: bool = False,
    scope_allow: list[str] | None = None,
    scope_deny: list[str] | None = None,
    scope_paths: list[str] | None = None,
    ask: bool = False,
    log_level: str | None = None,
    log_file: str | None = None,
    audit_log: str | None = None,
    json_logs: bool = False,
    no_wildcard_filter: bool = False,
    offline: bool = False,
) -> AgentResult:
    """Run the full agentic engagement against ``target_url``."""
    from src.pipeline import REPORT_MD_FILENAME, run_crawl_stage
    from src.scope import Scope

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # CLI-style flags that live on settings are applied here so the agent
    # run honours the same gentleness knobs as a plain ``scan``.
    if ffuf_delay is not None:
        settings.ffuf_delay_ms = ffuf_delay
    if ffuf_threads is not None:
        settings.ffuf_threads = ffuf_threads
    if max_endpoints > 0:
        settings.max_detect_endpoints = max_endpoints
    if no_wildcard_filter:
        settings.ffuf_wildcard_filter = False

    scope: Scope | None = None
    if scope_allow or scope_deny or scope_paths:
        scope = Scope(
            target_url,
            allowed_hosts=tuple(scope_allow or ()),
            deny_patterns=tuple(scope_deny or ()),
            allowed_paths=tuple(scope_paths or ()),
        )

    # ------------------------------------------------------------- recon
    endpoints, _ = run_crawl_stage(
        target_url,
        settings,
        output_dir=out_dir,
        use_ffuf=use_ffuf,
        wordlist=wordlist,
        manual_endpoints=manual_endpoints or [],
        scope=scope,
        offline=offline,
        use_cache=use_cache,
        cache_dir=cache_dir,
    )
    print(f"[AGENT] recon complete: {len(endpoints)} endpoint(s) discovered")

    # ------------------------------------------------------------ state
    state = AgentState(
        target_url=target_url,
        settings=settings,
        endpoints=endpoints,
        max_iterations=max_iterations,
    )

    planner = build_planner(planner_name, provider=provider, settings=settings)
    print(f"[AGENT] planner: {planner.name} (max {max_iterations} iterations)")
    tools = ToolRegistry()

    # ------------------------------------------------------------- loop
    stopped_reason = "planner stop"
    for iteration in range(1, max_iterations + 1):
        state.iteration = iteration
        action: AgentAction = planner.next_action(state)
        if action.action == "stop":
            stopped_reason = action.reasoning
            print(f"[AGENT] stop: {action.reasoning}")
            break

        result = tools.execute(action, state)
        _print_trace_entry(state.probe_history[-1])

        if action.action == "detect" and result.new_findings == 0:
            # Nothing new from a probe -> allow one more deepening pass,
            # then converge. Tracked via new_last_iteration in state.
            pass
        if result.new_findings > 0:
            print(f"[AGENT] +{result.new_findings} new finding(s)")
    else:
        stopped_reason = f"iteration budget exhausted ({max_iterations})"
        print(f"[AGENT] budget exhausted after {max_iterations} iterations")

    # ------------------------------------------------------------ report
    report_params = {
        "output_dir": str(out_dir),
        "provider": provider if run_analyzer else None,
        "write_pdf": write_pdf,
    }
    report_result = tools.execute(AgentAction("report", report_params, stopped_reason), state)
    print(f"[AGENT] {report_result.summary}")

    # Post-process verified count (raw survives to_dict round-trip).
    verified = sum(1 for f in state.findings if f.raw.get("verified"))
    trace_path = out_dir / TRACE_FILENAME
    report_path = out_dir / REPORT_MD_FILENAME

    return AgentResult(
        target_url=target_url,
        output_dir=out_dir,
        iterations=state.iteration,
        endpoint_count=len(state.endpoints),
        finding_count=len(state.findings),
        verified_count=verified,
        probe_history=state.probe_history,
        findings=state.findings,
        trace_path=trace_path,
        report_path=report_path,
    )
