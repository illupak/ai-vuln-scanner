# PROJECT STATE — AI-Powered Web Vuln Scanner & Pentesting Assistant

> Read this file FIRST on every session resume. It is the canonical handoff point.

## Project
- Goal: CLI tool — input URL → crawl endpoints (ffuf + custom) → detect vulns (XSS/SQLi/IDOR/SSRF) → AI analyze (FP reduction, payload suggestions, mutation) → auto PDF pentest report with CVSS-like scoring.
- Folder: `/home/illupak/Projects/AI-Powered-tool/`
- Plan: `.hermes/plans/2026-08-06_012629-web-vuln-scanner.md`
- Active todo list lives in the Hermes `todo` tool (not a file).
- Memory holds project facts + session protocol (auto-injected each session).

## Decisions (locked)
- ffuf as subprocess for bruteforcing endpoints.
- Target scope: any URL BUT with ownership confirmation prompt before scanning.
- Authorized testing of own targets only. Confirmed.
- AI: provider-agnostic multi-provider — OpenAI / Anthropic / Ollama adapters, each with own key + active endpoint, swappable. Degraded mode (no AI) must work.
- Assumed context budget: ~40k tokens/session. Small verifiable steps.

## Open questions (need answers during build)
1. PDF lib: reportlab (installed, richer) vs fpdf2. Default: reportlab.
2. ffuf wordlist: ship `wordlists/common.txt` (10 entries) + allow custom. Default: yes.
3. Local test target: build self-contained vulnerable Flask fixture in `lab/` (recommended) vs use VM (DC01/Juice Shop/DVWA). Default: build `lab/`.

## Progress
- Session 1 (Foundation) COMPLETE — 35/35 tests pass, all committed.
  - T1.1 scaffold: venv (.venv), deps (requests/bs4/dotenv/reportlab/pytest), git repo, pyproject, README, .env.example, wordlists/common.txt. Commit 19fc09d.
  - T1.2 config: `src/config.py` + tests (provider validation, bool/float parsing). 6 tests.
  - T1.3 http client: `src/http_client.py` + tests (normalized Response, truncation, delay, retries). Local fixture server.
  - T1.4 url utils: `src/url_utils.py` + tests (normalize, scheme checks, authz gate).
  - T1.5 CLI: `src/cli.py` — subcommands scan/report/crawl, `--version`, config load, authorization gate wired. 35 tests total.
- NOTE: `src/cli` package dir removed (shadowed `src/cli.py`); cli is a module now. Entry point: `ai-vuln-scan = src.cli:main` in pyproject.

## Next step (Session 3 — Detection)
- T3.1: `src/vuln_models.py` (Finding dataclass) + `src/detectors/base.py` (Detector protocol) + `src/detectors/registry.py`.
- T3.2: XSS detector — reflection of sentinels + payload reflection in HTML.
- T3.3: SQLi detector — error-string + boolean/UNION heuristics (safe, non-destructive).
- T3.4: IDOR detector — numeric-id traversal (1, 2, 3 vs 100, 101) response-shape diff.
- T3.5: SSRF detector — out-of-band URL params with canary host, blocked response probe.
- T3.6: detection engine orchestration — feeds endpoints + findings to AI analyzer + writes `output/findings_<ts>.json`.

## How to verify Session 2 (user)
```bash
cd /home/illupak/Projects/AI-Powered-tool && source .venv/bin/activate
pytest -q                       # 61 passed
git log --oneline | head -4     # scaffold, config, http_client, url_utils, cli, STATE1, crawler, ffuf, models, orchestrator
```

## Session 2 details
- T2.1 crawler (commit on master): `src/crawler.py` — BeautifulSoup BFS, depth cap, robots.txt Disallow prefix, same-host scope, form parsing, query-variant dedupe. 11 tests.
- T2.2 ffuf runner: `src/ffuf_runner.py` — subprocess wrapper, JSON parse → `FfufHit` dataclass, FfufError on missing binary / wordlist / parse / timeout / empty output. 10 tests.
- T2.3 endpoint model: `src/models.py` — frozen `Endpoint` dataclass + `DiscoverySource` enum; round-trip JSON via `to_dict`/`from_dict`. 2 tests.
- T2.4 orchestrator: `src/orchestrator.py` — `CrawlOrchestrator.run()` merges crawler + ffuf hits into `Endpoint` list, `save_results()` writes JSON. `wordlists/common.txt` shipped. `Settings.ffuf_path` env-tunable. 3 tests.
- 61/61 tests passing at end of session. Commits: master has scaffold + S1 + T2.1 + T2.2 + T2.3 + T2.4.