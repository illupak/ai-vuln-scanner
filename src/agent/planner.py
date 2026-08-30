"""Planners: the agent's brain.

A planner reads the :class:`AgentState` and emits one :class:`AgentAction`
per iteration — the single next best thing to do. Two implementations:

- :class:`HeuristicPlanner` — deterministic rules that encode the S19/S20
  methodology: recon sweep first, then the evidence gate, then auth-surface
  deepening, then surface expansion when auth routes are missing, then stop
  on convergence. Testable with no network and no API key.
- :class:`LLMPlanner` — an ``AIProvider``-backed planner. The state summary
  and the tool schema are sent to the model, which returns a JSON action.
  Any failure (no provider, bad JSON, invalid action) falls back to the
  heuristic planner, so the loop never crashes because of the model.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from src.ai_providers.base import AIProvider, strip_code_fence
from src.config import Settings
from src.detectors.base import ALL_CATEGORIES

from src.agent.state import (
    AUTH_FOCUS_CATEGORIES,
    DEFAULT_AUTH_ROUTES,
    AgentAction,
    AgentState,
)

logger = logging.getLogger(__name__)

VALID_ACTIONS = ("detect", "add_endpoints", "verify", "stop")


def _parse_json_tolerant(raw: str) -> dict[str, Any]:
    """Best-effort JSON parse of a model response (no provider call).

    Tries the raw text, then the first balanced {...} block. Returns an
    empty dict when nothing parses so callers can fall back safely.
    """
    text = strip_code_fence(raw).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            pass
    return {}


class HeuristicPlanner:
    """Deterministic planner encoding the project's pentest methodology."""

    name = "heuristic"

    def next_action(self, state: AgentState) -> AgentAction:
        # 1. Recon sweep: probe every endpoint not yet fully swept.
        unswept = [ep for ep in state.endpoints if ep.url not in state.swept_urls]
        if unswept:
            return AgentAction(
                "detect",
                {"categories": [], "endpoints": "sweep"},
                f"recon sweep: run all detectors over {len(unswept)} "
                f"unprobed endpoint(s)",
            )

        # 2. Evidence gate: verify new findings before anything else.
        unverified = state.unchecked_findings()
        if unverified:
            return AgentAction(
                "verify",
                {},
                f"evidence gate: replay {len(unverified)} unverified "
                f"finding(s) before reporting (verify-before-report rule)",
            )

        # 3. Auth-surface deepening: if the surface exists but injection /
        #    access-control probes came back clean, probe it again with the
        #    auth-focused category set (S20: login SQLi, role privesc,
        #    NoSQLi path params were only found by targeted auth probes).
        auth_unprobed = [
            ep for ep in state.auth_endpoints()
            if ep.url not in state.auth_probed_urls
        ]
        if auth_unprobed and state.auth_categories_clean() and state.iteration >= 1:
            return AgentAction(
                "detect",
                {"categories": list(AUTH_FOCUS_CATEGORIES), "endpoints": "auth"},
                f"auth-surface deepening: re-probe {len(auth_unprobed)} "
                f"auth endpoint(s) with {len(AUTH_FOCUS_CATEGORIES)} "
                f"auth-focused categories (S20 lesson)",
            )

        # 4. Surface expansion: no explicit login/register/signup route was
        #    discovered at all — offer the common hidden auth routes (SPA
        #    lesson: link-crawling misses the /rest/* + /api/* surface that
        #    holds the interesting auth bugs — S20 V-01/V-03/V-07).
        if not state.has_explicit_auth_route() and not state.auth_routes_added:
            return AgentAction(
                "add_endpoints",
                {"routes": DEFAULT_AUTH_ROUTES},
                "no login/register surface discovered; adding common hidden "
                "API routes (SPA targets hide their real surface)",
            )

        # 5. Convergence: everything swept, verified, and deepened.
        return AgentAction(
            "stop",
            {},
            "coverage converged: all endpoints swept, findings verified, "
            f"auth surface checked ({state.iteration}/{state.max_iterations} "
            "iterations used)",
        )


class LLMPlanner:
    """LLM-backed planner; falls back to the heuristic planner on any error."""

    name = "llm"

    TOOL_SCHEMA = {
        "detect": {
            "description": "Run vulnerability detectors over endpoints",
            "params": {
                "categories": ["list of detector category ids, empty = all"],
                "endpoints": '"all" | "auth" | "sweep" | [exact urls]',
            },
        },
        "add_endpoints": {
            "description": "Add explicit routes to the endpoint set",
            "params": {"routes": ["list of URL paths, e.g. /api/login"]},
        },
        "verify": {
            "description": "Replay detectors to confirm findings (evidence gate)",
            "params": {"keys": ["optional list of [category, url, param] triples"]},
        },
        "stop": {
            "description": "End the engagement (converged or budget exhausted)",
            "params": {},
        },
    }

    SYSTEM_PROMPT = """You are the planning module of an autonomous penetration-testing agent.
Rules you MUST follow:
1. Only ever emit actions from the provided tool schema — you have no other abilities.
2. Never target hosts outside the declared scope; never attempt destructive or DoS actions.
3. Every finding must pass the evidence gate (verify) before it may be reported.
4. Prefer the cheapest action that advances the engagement: sweep new endpoints,
   verify findings, deepen on the auth surface, then stop when converged.
5. Respond with a single JSON object only: {"action": ..., "params": ..., "reasoning": "..."}."""

    def __init__(self, provider: AIProvider, fallback: HeuristicPlanner | None = None):
        self.provider = provider
        self.fallback = fallback or HeuristicPlanner()

    def next_action(self, state: AgentState) -> AgentAction:
        try:
            raw = self.provider.complete(
                self._build_prompt(state),
                json_mode=True,
                temperature=0.1,
            )
            parsed = _parse_json_tolerant(raw)
            action = self._validate(parsed, state)
            if action is not None:
                return action
            logger.warning("LLM planner returned an invalid action; falling back")
        except Exception as exc:  # noqa: BLE001 - any model failure -> heuristic
            logger.warning("LLM planner failed (%s); falling back to heuristic", exc)
        return self.fallback.next_action(state)

    # ------------------------------------------------------------------ misc
    def _build_prompt(self, state: AgentState) -> str:
        summary = state.to_summary()
        return (
            self.SYSTEM_PROMPT
            + "\n\nDeclared scope: "
            + state.target_url
            + "\nAvailable detector categories: "
            + ", ".join(ALL_CATEGORIES)
            + "\n\nCurrent state (JSON):\n"
            + json.dumps(summary, indent=1)
            + "\n\nTool schema (JSON):\n"
            + json.dumps(self.TOOL_SCHEMA, indent=1)
            + "\n\nChoose the single best next action. "
            + "Respond with ONLY the JSON object."
        )

    def _validate(self, parsed: Any, state: AgentState) -> AgentAction | None:
        if not isinstance(parsed, dict):
            return None
        action = parsed.get("action")
        if action not in VALID_ACTIONS:
            return None
        params = parsed.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        reasoning = str(parsed.get("reasoning", ""))[:300]

        if action == "detect":
            cats = params.get("categories") or []
            if isinstance(cats, list) and all(c in ALL_CATEGORIES for c in cats):
                params["categories"] = cats
            else:
                params["categories"] = []
            spec = params.get("endpoints", "all")
            if isinstance(spec, list):
                known = {ep.url for ep in state.endpoints}
                spec = [u for u in spec if u in known]
                if not spec:
                    return None
                params["endpoints"] = spec
            elif spec not in ("all", "auth", "sweep"):
                params["endpoints"] = "all"
        elif action == "add_endpoints":
            routes = params.get("routes") or []
            if not (isinstance(routes, list) and routes):
                return None
            params["routes"] = [str(r) for r in routes][:20]
        elif action == "verify":
            keys = params.get("keys")
            if keys is not None:
                if not isinstance(keys, list) or not all(
                    isinstance(k, list) and len(k) == 3 for k in keys
                ):
                    params["keys"] = None
        return AgentAction(action, params, reasoning)


def build_planner(
    name: str = "auto",
    provider: AIProvider | None = None,
    settings: Settings | None = None,
) -> HeuristicPlanner | LLMPlanner:
    """Planner factory.

    - ``heuristic`` -> deterministic planner (no model needed).
    - ``llm``       -> LLM planner; raises if no provider is available.
    - ``auto``      -> LLM when a provider is configured, else heuristic.
    """
    if name == "heuristic":
        return HeuristicPlanner()
    if name == "llm":
        if provider is None:
            raise ValueError("planner='llm' requires an AI provider")
        return LLMPlanner(provider)
    # auto
    return LLMPlanner(provider) if provider is not None else HeuristicPlanner()
