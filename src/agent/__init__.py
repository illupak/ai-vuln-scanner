"""Agentic scan loop: planner -> tool registry -> state -> evidence gate.

This package turns the linear ``crawl -> detect -> report`` pipeline into an
autonomous agent. The agent runs an iterative loop:

    1. **Plan**  — a planner (LLM-backed by default, deterministic heuristic
       fallback) reads the current state and picks the single best next
       action from a tool schema.
    2. **Act**   — the :class:`ToolRegistry` executes the action (run
       detectors, add endpoints, verify findings).
    3. **Observe** — findings are merged into the agent state; every action is
       recorded in ``probe_history`` (the agent's audit trail).
    4. **Repeat** until the planner says stop (coverage converged), the
       iteration budget is exhausted, or nothing new was found.

The evidence gate (``verify`` tool) replays the originating detector against
the finding's endpoint before anything is reported — the verify-before-report
rule learned in the S19/S20 manual-pentest comparison.

Public entry point: :func:`run_agentic_scan` (also exposed as the
``agent`` CLI subcommand).
"""
from src.agent.loop import AgentResult, run_agentic_scan
from src.agent.planner import HeuristicPlanner, LLMPlanner, build_planner
from src.agent.state import AgentAction, AgentState
from src.agent.tools import ToolRegistry

__all__ = [
    "AgentAction",
    "AgentResult",
    "AgentState",
    "HeuristicPlanner",
    "LLMPlanner",
    "ToolRegistry",
    "build_planner",
    "run_agentic_scan",
]
