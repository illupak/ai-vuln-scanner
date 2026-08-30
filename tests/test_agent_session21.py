"""S21: the agentic loop — planners, tool registry, evidence gate, e2e.

Covers:
- tolerant JSON parsing of model responses (LLM planner)
- the heuristic planner's full decision sequence (sweep -> verify ->
  auth deepening -> surface expansion -> convergence stop)
- LLM planner parse/validate/fallback behaviour with a fake provider
- the state's cross-iteration finding dedup (highest confidence wins)
- the tool registry: detect (merge + sweep bookkeeping), add_endpoints,
  and the evidence-gate verify tool against a live vulnerable fixture
- a full end-to-end agent run against a local API (SQLi login + NoSQLi
  path-param) producing a trace, findings, and a report
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.agent.loop import run_agentic_scan
from src.agent.planner import (
    HeuristicPlanner,
    LLMPlanner,
    _parse_json_tolerant,
)
from src.agent.state import AgentState
from src.agent.tools import ToolRegistry
from src.ai_providers.base import AIProvider
from src.config import load_settings
from src.models import DiscoverySource, Endpoint
from src.vuln_models import Finding

# ----------------------------------------------------------------------
# Live vulnerable fixture: crawlable index + SQLi login + NoSQLi path param
# ----------------------------------------------------------------------

VULN_INDEX = (
    b"<html><body>"
    b'<a href="/rest/user/login">login</a>'
    b'<a href="/rest/user/register">register</a>'
    b'<a href="/rest/track-order/1">order</a>'
    b"</body></html>"
)


class _VulnApiHandler(BaseHTTPRequestHandler):
    """Mini API with three intentionally vulnerable endpoints.

    Paths mirror the Juice Shop /rest/* surface so the detectors' path
    regexes engage (they target auth-shaped routes by design).
    """

    def _send(self, code: int, obj, ctype: str = "application/json") -> None:
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        from urllib.parse import unquote

        if self.path == "/":
            return self._send(200, VULN_INDEX, "text/html")
        if self.path.startswith("/rest/track-order/"):
            # The NoSQLi probe percent-encodes the payload in the path;
            # decode so the injection marker is recognisable.
            ident = unquote(self.path[len("/rest/track-order/"):])
            if "' || '1'=='1" in ident:  # NoSQLi path-param dump
                return self._send(200, {
                    "orders": [
                        {"id": i, "customer": f"leak{i}"} for i in range(60)
                    ]
                })
            if ident == "1":
                return self._send(
                    200, {"order": {"id": 1, "customer": "alice"}}
                )
            return self._send(404, {"error": "not found"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        try:
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
            data = json.loads(raw)
        except Exception:  # noqa: BLE001 - malformed body -> invalid creds
            data = {}
        if self.path == "/rest/user/login":
            email = str(data.get("email", ""))
            if "'" in email or " or " in email.lower():  # SQLi login bypass
                return self._send(200, {"token": "admin-jwt", "role": "admin"})
            return self._send(401, {"error": "invalid credentials"})
        if self.path == "/rest/user/register":
            # Accepts anything incl. weak passwords -> weak-password policy gap.
            return self._send(201, {
                "user": {"email": str(data.get("email", ""))}
            })
        return self._send(404, {"error": "not found"})

    def log_message(self, format, *args):  # noqa: A002 - silence test server
        pass


@pytest.fixture(scope="module")
def vuln_api_url():
    srv = HTTPServer(("127.0.0.1", 0), _VulnApiHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture(scope="module")
def settings():
    s = load_settings()
    s.max_detect_endpoints = 0  # unlimited for the tiny fixture
    s.ffuf_delay_ms = 0
    s.ffuf_threads = 1
    return s


# ------------------------------------------------------------------ helpers

def _ep(url: str, method: str = "GET", params: list[str] | None = None) -> Endpoint:
    return Endpoint(
        url=url, source=DiscoverySource.CRAWLER, method=method,
        params=list(params or ()),
    )


def _finding(category: str = "sqli", url: str = "http://t/api/login",
             param: str = "email", confidence: float = 0.9) -> Finding:
    return Finding(
        name=f"{category} test", category=category, url=url, method="POST",
        param=param, confidence=confidence, evidence="evidence",
        detector=category, raw={},
    )


# ------------------------------------------------ tolerant JSON (LLM planner)

def test_parse_json_tolerant_fences_and_prose():
    assert _parse_json_tolerant(
        '```json\n{"action": "stop", "params": {}, "reasoning": "x"}\n```'
    )["action"] == "stop"
    assert _parse_json_tolerant(
        'Sure! Here is my decision: {"action": "verify", "params": {}}'
    )["action"] == "verify"


def test_parse_json_tolerant_garbage_returns_empty():
    assert _parse_json_tolerant("I have no idea what to do") == {}
    assert _parse_json_tolerant("") == {}


# ---------------------------------------------------- heuristic planner rules

def test_heuristic_first_action_is_recon_sweep(settings):
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/"), _ep("http://t/api/login")],
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "detect"
    assert action.params["endpoints"] == "sweep"
    assert action.params["categories"] == []


def test_heuristic_verifies_before_new_probes(settings):
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
        findings=[_finding()],
        swept_urls={"http://t/api/login"},
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "verify"


def test_heuristic_auth_deepening_after_clean_sweep(settings):
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
        swept_urls={"http://t/api/login"},
        iteration=1,
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "detect"
    assert action.params["endpoints"] == "auth"
    assert "sqli" in action.params["categories"]
    assert "auth_broken" in action.params["categories"]


def test_heuristic_adds_auth_routes_when_surface_missing(settings):
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/"), _ep("http://t/rest/admin")],
        swept_urls={"http://t/", "http://t/rest/admin"},
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "add_endpoints"
    assert action.params["routes"]
    assert any("login" in r for r in action.params["routes"])


def test_heuristic_skips_expansion_when_login_route_exists(settings):
    """A crawled /login route means the auth surface is already known."""
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/login", "POST", ["email", "password"])],
        swept_urls={"http://t/login"},
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "stop"  # nothing left to do, no expansion


def test_heuristic_stops_on_convergence(settings):
    f = _finding()
    f.raw["verified"] = True
    f.raw["verified_checked"] = True  # evidence gate already replayed it
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
        findings=[f],
        swept_urls={"http://t/api/login"},
        auth_probed_urls={"http://t/api/login"},
        iteration=3,
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action == "stop"


def test_heuristic_skips_deepening_when_auth_findings_exist(settings):
    """Once injection/access-control findings fired, no redundant second pass."""
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
        findings=[_finding(category="sqli", url="http://t/api/login")],
        swept_urls={"http://t/api/login"},
        iteration=1,
    )
    action = HeuristicPlanner().next_action(state)
    assert action.action != "detect"  # verify (or stop), not a re-probe


# ------------------------------------------------------------ state dedup

def test_state_merge_dedupes_and_keeps_highest_confidence(settings):
    state = AgentState(target_url="http://t", settings=settings)
    assert state.merge_findings([_finding(confidence=0.7)]) == 1
    # Same key, lower confidence -> no new finding, no downgrade.
    assert state.merge_findings([_finding(confidence=0.5)]) == 0
    assert state.findings[0].confidence == 0.7
    # Same key, higher confidence -> upgrades in place.
    assert state.merge_findings([_finding(confidence=0.95)]) == 0
    assert state.findings[0].confidence == 0.95
    assert state.findings[0].raw["agent_iteration"] == 0


def test_state_add_endpoints_dedupe(settings):
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
    )
    eps = [_ep("http://t/api/login"), _ep("http://t/api/register")]
    assert state.add_endpoints(eps) == 1
    assert len(state.endpoints) == 2


# ------------------------------------------------------ LLM planner behaviour

class _FakeProvider(AIProvider):
    """Minimal AIProvider stand-in: scripted responses / failures."""

    name = "fake"

    def __init__(self, response=None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[str] = []

    def complete(self, prompt: str, *, json_mode=False, temperature=0.0) -> str:
        self.calls.append(prompt)
        if self.error is not None:
            raise self.error
        return self.response or ""


def test_llm_planner_parses_model_action(settings):
    provider = _FakeProvider(
        '{"action": "stop", "params": {}, "reasoning": "done"}'
    )
    planner = LLMPlanner(provider)
    state = AgentState(target_url="http://t", settings=settings)
    action = planner.next_action(state)
    assert action.action == "stop"
    assert action.reasoning == "done"
    assert provider.calls  # prompt was built and sent


def test_llm_planner_ignores_unknown_endpoint_urls(settings):
    provider = _FakeProvider(
        json.dumps({
            "action": "detect",
            "params": {"categories": ["sqli"], "endpoints": ["http://evil/"]},
            "reasoning": "probe",
        })
    )
    planner = LLMPlanner(provider)
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/api/login")],
    )
    # URL not in the endpoint set -> action rejected -> heuristic fallback.
    action = planner.next_action(state)
    assert action.action == "detect"
    assert action.params["endpoints"] == "sweep"


def test_llm_planner_falls_back_on_bad_json(settings):
    provider = _FakeProvider("I refuse to decide.")
    planner = LLMPlanner(provider)
    state = AgentState(
        target_url="http://t", settings=settings,
        endpoints=[_ep("http://t/")],
    )
    action = planner.next_action(state)
    assert action.action == "detect"  # heuristic sweep fallback


def test_llm_planner_falls_back_on_provider_error(settings):
    provider = _FakeProvider(error=RuntimeError("api down"))
    planner = LLMPlanner(provider)
    state = AgentState(target_url="http://t", settings=settings)
    # Empty state -> heuristic suggests expanding the surface, not crashing.
    action = planner.next_action(state)
    assert action.action == "add_endpoints"


# --------------------------------------------------------------- tool registry

def test_detect_tool_merges_findings_and_marks_swept(settings, vuln_api_url):
    state = AgentState(
        target_url=vuln_api_url, settings=settings,
        endpoints=[
            _ep(f"{vuln_api_url}/rest/user/login", "POST", ["email", "password"])
        ],
    )
    tools = ToolRegistry()
    result = tools.execute(
        type("A", (), {"action": "detect", "params": {"categories": ["auth_broken"],
                                                      "endpoints": "all"},
                       "reasoning": "test"})(),
        state,
    )
    assert result.ok
    assert result.new_findings >= 1
    assert vuln_api_url + "/rest/user/login" in state.swept_urls
    # The login-SQLi bypass finding is categorized "sqli" (A03) by the
    # detector — the S20 V-01 lesson, where the login bypass was reported
    # as SQL injection, not broken auth.
    assert any(f.category == "sqli" for f in state.findings)
    assert state.probe_history[-1]["action"] == "detect"


def test_add_endpoints_tool_builds_manual_endpoints(settings):
    state = AgentState(target_url="http://t:3000", settings=settings)
    tools = ToolRegistry()
    result = tools.execute(
        type("A", (), {"action": "add_endpoints",
                       "params": {"routes": ["/rest/user/login", "/api/users"]},
                       "reasoning": "test"})(),
        state,
    )
    assert result.ok
    assert result.detail["added"] == 2
    assert state.auth_routes_added is True
    urls = {ep.url for ep in state.endpoints}
    assert "http://t:3000/rest/user/login" in urls


def test_verify_tool_reproduces_findings(settings, vuln_api_url):
    """Evidence gate: a real detector replay marks the finding verified."""
    login = _ep(f"{vuln_api_url}/rest/user/login", "POST", ["email", "password"])
    orders = _ep(f"{vuln_api_url}/rest/track-order/1", "GET")
    state = AgentState(
        target_url=vuln_api_url, settings=settings,
        endpoints=[login, orders],
    )
    tools = ToolRegistry()

    detect = tools.execute(
        type("A", (), {"action": "detect",
                       "params": {"categories": ["auth_broken", "nosqli"],
                                  "endpoints": "all"},
                       "reasoning": "test"})(),
        state,
    )
    assert detect.new_findings >= 1
    assert all(not f.raw.get("verified_checked") for f in state.findings)

    verify = tools.execute(
        type("A", (), {"action": "verify", "params": {}, "reasoning": "gate"})(),
        state,
    )
    assert verify.detail["checked"] >= 1
    assert verify.detail["verified"] >= 1
    # Every finding was examined by the gate; the reproducible ones carry
    # verified=True. The rest are flagged as unverified candidates.
    assert all(f.raw.get("verified_checked") for f in state.findings)
    assert any(f.raw.get("verified") for f in state.findings)
    # The trace records the evidence gate.
    assert any(h["action"] == "verify" for h in state.probe_history)


# ------------------------------------------------------------------ end-to-end

def test_agent_loop_e2e_heuristic(tmp_path, settings, vuln_api_url):
    """Full agentic engagement against the vulnerable fixture API."""
    result = run_agentic_scan(
        vuln_api_url, settings, tmp_path,
        planner_name="heuristic",
        max_iterations=5,
        use_cache=False,
        write_pdf=False,
    )
    assert result.iterations >= 3
    assert result.finding_count >= 2
    assert result.verified_count >= 1
    assert result.trace_path is not None and result.trace_path.exists()
    assert result.report_path is not None and result.report_path.exists()

    actions = [h["action"] for h in result.probe_history]
    assert "detect" in actions
    assert "verify" in actions
    assert actions[-1] == "report"

    trace = json.loads(result.trace_path.read_text())
    assert trace["target"] == vuln_api_url
    assert trace["state"]["findings"]
    # Login SQLi bypass (V-01 lesson) is categorized sqli/A03.
    assert any(f["category"] == "sqli" for f in trace["state"]["findings"])
    assert any(f["category"] == "nosqli" for f in trace["state"]["findings"])

    findings = json.loads((tmp_path / "findings.json").read_text())
    assert findings["finding_count"] == result.finding_count


def test_agent_loop_llm_planner_stop(tmp_path, settings, vuln_api_url):
    """An LLM planner that immediately says stop still yields a valid run."""
    provider = _FakeProvider(
        '{"action": "stop", "params": {}, "reasoning": "abort per policy"}'
    )
    result = run_agentic_scan(
        vuln_api_url, settings, tmp_path,
        planner_name="llm",
        provider=provider,
        max_iterations=3,
        use_cache=False,
        write_pdf=False,
    )
    assert result.iterations == 1
    assert result.trace_path is not None and result.trace_path.exists()
    assert result.report_path is not None and result.report_path.exists()


def test_cli_agent_subcommand(tmp_path, settings, vuln_api_url):
    """The `agent` CLI subcommand runs end to end."""
    from src.cli import main

    rc = main([
        "agent", vuln_api_url,
        "--planner", "heuristic",
        "--output-dir", str(tmp_path),
        "--no-pdf", "--no-cache", "--no-ai",
    ])
    assert rc == 0
    assert (tmp_path / "agent_trace.json").exists()
    assert (tmp_path / "report.md").exists()
