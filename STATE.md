# AI-Powered Pentest Tool — State Handoff

## Status: Session 4 complete (AI providers). Session 5 (reporting) ready to begin.

---

## Test count (after S4)
- Total: 139 / 139 passing (10.3s)
- Session-4 additions: 37 tests
  - test_ai_registry.py (5) — factory: none->None, missing key->None, ollama no-key, unknown name raises
  - test_ai_openai.py (5) — injected fake client, json_mode + fence strip, empty/sdk-error wrapping, custom base_url/key
  - test_ai_anthropic.py (5) — same seam pattern; json_mode via prompt instruction (no response_format API)
  - test_ai_ollama.py (9) — httpx-like fake client + requests.Session seam, /api/chat payload shape, format=json, fence strip, error wrapping, factory round-trip
  - test_ai_analyzer.py (12) — FP analyzer verdicts, confidence delta + clamp, unknown verdict/non-JSON/provider-error fallbacks, payload mutation count/fallback/filtering

## Commits this session
- 37429d9 feat: AI provider protocol + OpenAI + Anthropic adapters (Task 4.1, 4.2, 4.3)
- 3ecdf78 feat: Ollama provider adapter (Task 4.4)
- c570e63 feat: AI false-positive reduction analyzer + payload mutation (Task 4.5, 4.6)

## New files
- src/ai_providers/base.py — AIProvider protocol (name, complete(prompt, json_mode, temperature)) + ProviderError + strip_code_fence()
- src/ai_providers/registry.py — get_provider(settings, name=None): returns None when unconfigured (degraded mode), raises ProviderError on unknown names. Lazy adapter imports.
- src/ai_providers/openai_provider.py — lazy openai SDK import, custom base_url passthrough, json_mode via response_format
- src/ai_providers/anthropic_provider.py — lazy anthropic SDK import, json_mode via prompt instruction (API has no response_format), max_tokens 4096
- src/ai_providers/ollama_provider.py — pure HTTP /api/chat, no SDK required; seams: http_client (httpx-like) or session (requests)
- src/ai_providers/__init__.py — package marker
- src/ai_analyzer.py — analyze_finding() + mutate_payloads()

## Key design decisions (S4)
1. AIProvider protocol: single `complete(prompt, *, json_mode=False, temperature=0.2) -> str` — minimal surface, every adapter implements it; fakes in tests subclass it.
2. Factory returns None (not an exception) when AI unconfigured — downstream features degrade to detection-only mode. Unknown provider names raise ProviderError with a clear message.
3. Lazy SDK imports in adapters: package imports and works (incl. Ollama path) with zero SDKs installed; ProviderError with install hint raised only on first use.
4. Test seams: every adapter accepts an injected fake client (openai/Anthropic) or http_client/session (Ollama) — 100% offline testability, no network/mocks of sys.modules needed except one base-url test.
5. Ollama uses /api/chat (native format with `format: json` flag for JSON mode), NOT the OpenAI-compat endpoint — native endpoint is simpler and supports structured output.
6. analyze_finding() returns a NEW Finding with confidence adjusted by clamped [-0.5, +0.5] delta; verdict + reasoning + delta stored in finding.raw (ai_verdict/ai_reasoning/ai_confidence_adj/ai_false_positive). Original untouched on any failure (provider error, non-JSON, unknown verdict).
7. mutate_payloads() returns [original] on any failure — caller always has a payload to try; dedups + filters empties + caps at requested count.
8. All AI errors log a warning and degrade gracefully — AI is an enhancement, never a single point of failure.

## Config fields used (from src/config.py)
- ai_provider: none|openai|anthropic|ollama (validated at Settings construction)
- openai_api_key, openai_model (default gpt-4o-mini), openai_base_url
- anthropic_api_key, anthropic_model (default claude-sonnet-4-5), anthropic_base_url
- ollama_model (default llama3.2), ollama_base_url (default http://localhost:11434)

## Session 5 plan (reporting + integration)
- T5.1: findings model + CVSS-like severity scoring (severity.py: score Finding by category heuristics, evidence strength, confidence; output 0-10 + label)
- T5.2: Markdown report generator (report_md.py: findings table, per-finding detail, remediation, severity summary)
- T5.3: PDF report generator (reportlab or fpdf — user asked for PDFs originally)
- T5.4: AI report writer (exec summary + remediation via ai_analyzer/provider)
- T5.5: End-to-end 'scan full' integration (CLI: crawl -> detect -> analyze -> report in one command)

## Remaining
- S5: T5.1-T5.5 (5 tasks)
- S6: hardening (rate limit, scope enforcement, wordlists, stealth, plugins, cache, logging)
