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

## Next step (Session 2 — Crawling)
- T2.1: `src/crawler.py` — BeautifulSoup BFS crawler (same-origin links + forms, depth limit, dedupe, robots.txt awareness) + tests with local fixture HTML.
- T2.2: `src/ffuf_runner.py` — ffuf subprocess wrapper, JSON output parsing into endpoint objects, tests with mocked subprocess.
- T2.3: `src/models.py` (Endpoint dataclass) + `src/storage.py` (JSON persistence) + tests.
- T2.4: crawl orchestration — `python -m src.cli crawl <url>` writes `output/crawl_<ts>.json` + summary.

## How to verify Session 1 (user)
```bash
cd /home/illupak/Projects/AI-Powered-tool && source .venv/bin/activate
pytest -q            # expect 35 passed
python -m src.cli --help
printf 'yes\n' | python -m src.cli scan http://192.168.1.10:8080/   # proceeds
printf 'no\n'  | python -m src.cli scan http://example.com          # aborts exit 1
```