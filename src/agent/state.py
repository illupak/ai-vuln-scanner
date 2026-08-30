"""Agent state: everything the planner sees and mutates between iterations.

``AgentState`` is the agent's short-term memory. It holds the discovered
endpoints, the findings accumulated so far (deduplicated across iterations),
the probe history (an audit trail of every action taken), and the iteration
budget. Planners read it; tools mutate it through the documented methods;
the loop persists it to ``agent_trace.json`` after the run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.config import Settings
from src.models import Endpoint
from src.vuln_models import Finding

# URL substrings that mark an endpoint as part of the authentication /
# account surface — the highest-value targets for injection and
# access-control probes (the S20 manual-pentest lesson). Lookup surfaces
# like /rest/track-order are deliberately NOT here: they are covered by
# the sweep's own detectors (nosqli path-param etc.), and counting them as
# auth would suppress the login/register surface expansion below.
AUTH_SURFACE_HINTS = (
    "login", "signin", "sign-in", "auth", "register", "signup", "sign-up",
    "account", "profile", "session", "token", "user", "users", "password",
    "admin",
)

# Route-name markers that mean "an explicit authentication route exists".
AUTH_ROUTE_MARKERS = ("login", "register", "signin", "signup", "sign-in", "sign-up")

# Generic auth/account routes commonly hidden from link-crawlers in SPA
# applications. The heuristic planner offers these when the crawled surface
# contains no auth-looking endpoint (the Juice Shop /rest/* API lesson).
DEFAULT_AUTH_ROUTES = [
    "/login", "/signin", "/register", "/signup",
    "/api/login", "/api/register", "/api/user", "/api/users",
    "/rest/user/login", "/rest/user/register", "/rest/track-order/1",
]

# Categories the heuristic planner re-probes on the auth surface after the
# initial sweep came back clean (second-pass deepening).
AUTH_FOCUS_CATEGORIES = (
    "auth_broken", "sqli", "nosqli", "bac", "idor", "data_exposure",
)


@dataclass
class AgentAction:
    """A single decision emitted by a planner."""

    action: str  # one of: detect | add_endpoints | verify | stop
    params: dict[str, Any] = field(default_factory=dict)
    reasoning: str = ""


def finding_key(f: Finding) -> tuple[str, str, str]:
    """Identity of a finding for cross-iteration dedup: (category, url, param)."""
    return (f.category, f.url, f.param)


def looks_like_auth(url: str) -> bool:
    """True when the URL path hints at an auth/account/order surface."""
    path = url.lower()
    return any(hint in path for hint in AUTH_SURFACE_HINTS)


@dataclass
class AgentState:
    """Mutable state threaded through the agent loop."""

    target_url: str
    settings: Settings
    endpoints: list[Endpoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    probe_history: list[dict] = field(default_factory=list)
    iteration: int = 0
    max_iterations: int = 5
    # Per-surface probe bookkeeping (prevents re-probing the same thing).
    swept_urls: set[str] = field(default_factory=set)
    auth_probed_urls: set[str] = field(default_factory=set)
    auth_routes_added: bool = False
    new_last_iteration: int = 0

    # ------------------------------------------------------------------ reads
    def endpoint_by_url(self, url: str) -> Endpoint | None:
        for ep in self.endpoints:
            if ep.url == url:
                return ep
        return None

    def auth_endpoints(self) -> list[Endpoint]:
        return [ep for ep in self.endpoints if looks_like_auth(ep.url)]

    def unchecked_findings(self) -> list[Finding]:
        """Findings the evidence gate has not yet replayed.

        ``raw["verified_checked"]`` is set by the verify tool for every
        finding it examines — reproduced or not — so findings that fail
        replay are flagged (visible in the report) but never re-tried,
        which keeps the loop from spinning on them.
        """
        return [f for f in self.findings if not f.raw.get("verified_checked")]

    def auth_categories_clean(self) -> bool:
        """True when no auth-surface finding has fired yet."""
        return not any(f.category in AUTH_FOCUS_CATEGORIES for f in self.findings)

    def has_explicit_auth_route(self) -> bool:
        """True when a login/register/signup route is in the endpoint set."""
        return any(
            any(marker in ep.url.lower() for marker in AUTH_ROUTE_MARKERS)
            for ep in self.endpoints
        )

    # ----------------------------------------------------------------- writes
    def merge_findings(self, new: list[Finding]) -> int:
        """Merge findings in, dedup by (category, url, param) keeping the
        highest confidence. Returns how many NEW findings were added."""
        by_key = {finding_key(f): f for f in self.findings}
        added = 0
        for f in new:
            key = finding_key(f)
            existing = by_key.get(key)
            if existing is None:
                f.raw["agent_iteration"] = self.iteration
                by_key[key] = f
                added += 1
            elif f.confidence > existing.confidence:
                existing.confidence = f.confidence
                existing.evidence = f.evidence or existing.evidence
                existing.raw["agent_iteration"] = self.iteration
        self.findings = sorted(by_key.values(), key=lambda x: (x.url, x.category))
        return added

    def add_endpoints(self, endpoints: list[Endpoint]) -> int:
        """Add endpoints not already present. Returns how many were added."""
        known = {ep.url for ep in self.endpoints}
        added = 0
        for ep in endpoints:
            if ep.url not in known:
                self.endpoints.append(ep)
                known.add(ep.url)
                added += 1
        return added

    def record(self, action: str, params: dict, reasoning: str,
               summary: str, new_findings: int) -> None:
        """Append one probe-history entry (the agent's audit trail)."""
        self.probe_history.append({
            "iteration": self.iteration,
            "action": action,
            "params": params,
            "reasoning": reasoning,
            "result": summary,
            "new_findings": new_findings,
        })
        self.new_last_iteration = new_findings

    # ------------------------------------------------------------- summaries
    def to_summary(self) -> dict:
        """Compact JSON-able view of the state for the LLM planner + trace."""
        return {
            "target": self.target_url,
            "iteration": self.iteration,
            "max_iterations": self.max_iterations,
            "endpoints": [
                {"url": ep.url, "method": ep.method, "params": ep.params}
                for ep in self.endpoints
            ],
            "findings": [
                {
                    "name": f.name,
                    "category": f.category,
                    "url": f.url,
                    "param": f.param,
                    "confidence": round(f.confidence, 2),
                    "severity": f.severity,
                    "owasp": f.owasp,
                    "verified": bool(f.raw.get("verified")),
                }
                for f in self.findings
            ],
            "probe_history": self.probe_history[-5:],
            "swept_urls": sorted(self.swept_urls),
            "auth_probed_urls": sorted(self.auth_probed_urls),
        }

    def to_dict(self) -> dict:
        return {
            **self.to_summary(),
            "endpoints": [ep.to_dict() for ep in self.endpoints],
            "findings": [f.to_dict() for f in self.findings],
            "probe_history": self.probe_history,
            "auth_routes_added": self.auth_routes_added,
        }
