# AI-Powered Web Application Vulnerability Scanner

A CLI-based web application vulnerability scanner and pentesting assistant. It crawls a target,
discovers endpoints (including same-origin JavaScript bundles and ffuf/SecLists content
discovery), detects vulnerabilities with **21 rule-based detection categories**, then optionally
uses an **AI model to reduce false positives, grade confidence, mutate payloads, and write the
final report**.

```
Python 3.11+   |   425 tests passing   |   No Docker required
```

Built as a hands-on learning tool for web application security, network security, and AI
security engineering. Run it against your own lab targets (DVWA, OWASP Juice Shop, Metasploitable,
etc.) — **only scan systems you are authorized to test**.

---

## What this tool can do

- **Crawl & discover** — extracts links from HTML with BeautifulSoup, walks the same-origin scope,
  and optionally runs **ffuf + SecLists** content discovery to find hidden routes
  (`/admin`, `/backup.zip`, API endpoints, …) that no link points to.
- **Detect 21 vulnerability categories** with deterministic, rule-based detectors:

  | Group | Categories |
  |---|---|
  | Injection | SQL injection (error-based, **time-based blind**, **boolean blind**), XSS (reflected + stored), XXE, SSRF |
  | Access control | Broken access control (BAC), IDOR, auth bypass, auth issues |
  | Crypto & data | Weak crypto, sensitive data exposure, insecure storage |
  | Config & hygiene | Misconfiguration, outdated components, missing headers, observability leaks, obscurity-by-security, anti-automation gaps |
  | Web logic | Open redirect, input validation, deserialization, component exposure |

- **Analyze JavaScript** — extracts same-origin JS bundles and checks them for exposed secrets,
  endpoints, and sensitive patterns.
- **Authenticated scanning** — pass a cookie, bearer token, or custom headers and every request
  (crawl, probes, ffuf discovery) carries them, so post-login routes (BAC, IDOR, data exposure)
  become visible.
- **AI-assisted analysis** — per-finding false-positive verdicts with confidence scores,
  WAF-bypass payload mutation, and natural-language report writing (see
  [Using AI](#using-ai)).
- **Reports** — Markdown **and** PDF, with severity ratings and OWASP category mapping.
- **Scope & politeness controls** — host/path/regex scoping, request delays, ffuf throttle,
  endpoint caps, SPA wildcard filtering.
- **Operational features** — offline replay from cache, structured JSON audit log, JSON logs,
  plugin loading, rate limiting.
- **Proven** — a full run against OWASP Juice Shop v10 produced **63 findings with 0 false
  positives** (verified with AI review enabled).

---

## How it works

```
┌──────────┐   ┌─────────────────────────────────────┐   ┌──────────────────────┐
│  Target  │──▶│  STAGE 1: CRAWL                      │──▶│  endpoints.json       │
│   URL    │   │  • static link extraction (requests  │   │  (same-origin only)  │
│          │   │    + BeautifulSoup)                  │   │                      │
│          │   │  • same-origin JS bundle analysis    │   │                      │
│          │   │  • ffuf + SecLists discovery (opt.)  │   │                      │
│          │   └─────────────────────────────────────┘   └──────────┬───────────┘
│          │                                                         ▼
│          │   ┌─────────────────────────────────────┐   ┌──────────────────────┐
│          │   │  STAGE 2: DETECT                     │   │  findings.json        │
│          │   │  • 22 rule-based detectors, one per  │──▶│  raw findings with    │
│          │   │    category (registry contract)      │   │  evidence + severity  │
│          │   │  • passive analysis per endpoint     │   │                      │
│          │   │  • read-only active probes (SQLi     │   │                      │
│          │   │    time/boolean differentials, ...)  │   │                      │
│          │   └─────────────────────────────────────┘   └──────────┬───────────┘
│          │                                                         ▼
│          │   ┌─────────────────────────────────────┐   ┌──────────────────────┐
│          │   │  STAGE 3: AI ANALYZE (optional)      │   │  verified findings    │
│          │   │  • FP verdict + confidence per       │──▶│  + AI explanations    │
│          │   │    finding (default ON, --no-ai)     │   │  + WAF-bypass payloads│
│          │   │  • payload mutation for bypass       │   │                      │
│          │   └─────────────────────────────────────┘   └──────────┬───────────┘
│          │                                                         ▼
│          │   ┌─────────────────────────────────────┐   ┌──────────────────────┐
│          │   │  STAGE 4: REPORT                     │   │  report.md           │
│          │   │  • Markdown + PDF                    │──▶│  report.pdf          │
│          │   └─────────────────────────────────────┘   └──────────────────────┘
└──────────┘
```

The pipeline runs as `scan` (default: all stages). Each stage can be run alone with
`--stage {crawl,detect,report,full}`.

---

## Agentic mode (`agent`) — an autonomous pentesting agent

`scan` is a fixed pipeline: one pass, no feedback. `agent` wraps the same engine in a
**plan → act → observe** loop: a planner decides the next best action from the current
state, a tool registry executes it, new evidence feeds back into the state, and the loop
repeats until coverage converges or the iteration budget is exhausted.

```
┌────────────────────────────────────────────────────────────────────┐
│                        AGENT LOOP (src/agent/)                     │
│                                                                    │
│   ┌──────────┐     next action      ┌───────────────────────────┐  │
│   │ PLANNER  │─────────────────────▶│  TOOL REGISTRY            │  │
│   │ (brain)  │                      │  • detect (23 detectors)  │  │
│   │ • LLM    │                      │  • add_endpoints (routes) │  │
│   │   (auto) │◀────── state ────────│  • verify (evidence gate) │  │
│   │ • heuris-│                      │  • report                 │  │
│   │   tic    │                      └────────────┬──────────────┘  │
│   │   rules  │                                   │ results        │
│   └──────────┘                                   ▼                │
│         ▲                           ┌───────────────────────────┐  │
│         │        state summary     │  AGENT STATE (memory)      │  │
│         └──────────────────────────│  endpoints + findings +    │  │
│                                    │  probe history + budget    │  │
│                                    └───────────────────────────┘  │
│                                                                    │
│   stop when: planner says stop, coverage converged (no new        │
│   findings), or --max-iterations exhausted.                        │
└────────────────────────────────────────────────────────────────────┘
```

**The four components (this is the agent, not a script):**

1. **Planner (brain)** — `src/agent/planner.py`. Two interchangeable brains:
   - `heuristic` — deterministic methodology rules encoding the S19/S20 lessons:
     recon sweep first → evidence gate → auth-surface deepening → surface expansion
     when auth routes are missing (the SPA `/rest/*` lesson) → stop on convergence.
   - `llm` — the configured AI provider gets the state summary + tool schema and
     returns a JSON action. Any failure (no key, bad JSON, invalid action) falls
     back to the heuristic planner — the loop never crashes because of the model.
2. **Tool registry (hands)** — `src/agent/tools.py`. Four tools: `detect` (run any
   detector subset over any endpoint subset), `add_endpoints` (inject routes the
   crawler can't see), `verify` (the evidence gate), `report`.
3. **Agent state (memory)** — `src/agent/state.py`. Endpoints, deduplicated findings
   (highest confidence wins across iterations), probe history, per-surface
   bookkeeping (`swept_urls`, `auth_probed_urls`).
4. **Evidence gate (guardrail)** — every finding is *replayed* by its originating
   detector before it is reported. Reproduced findings are marked `verified`;
   non-reproduced ones are flagged as unverified candidates — never silently
   dropped, never reported as fact.

**Why the loop matters** (what a static pipeline misses): a single sweep only sees the
surface the crawler found. The agent *notices* when no auth/account surface exists,
expands the endpoint set with common hidden API routes, re-sweeps them, finds the
injection/access-control bugs that live there (SQLi login bypass, weak password
policy, NoSQLi path params, role privilege escalation), verifies each one by replay,
and only then writes the report.

```bash
# Autonomous run: plan -> probe -> verify -> report
python3 -m src.cli agent http://target/ --planner heuristic

# LLM-driven planning (falls back to heuristic automatically on any error)
python3 -m src.cli agent http://target/ --planner llm

# SPA targets: the agent adds hidden routes itself, or you can seed them
python3 -m src.cli agent http://target/ --manual-endpoints /rest/user/login \
    --manual-endpoints /api/users --max-iterations 6
```

Every run writes **`agent_trace.json`** — the full decision trail: each action, its
reasoning, and its outcome, plus the final state. It is the audit artifact that makes
the agent's behaviour explainable and demoable:

```json
{
  "schema_version": "1.0",
  "target": "http://127.0.0.1:3000",
  "finished_at": "...",
  "state": {
    "probe_history": [
      {"iteration": 1, "action": "detect", "reasoning": "recon sweep: ...",
       "result": "detected 12 candidate finding(s) ...", "new_findings": 12},
      {"iteration": 2, "action": "add_endpoints",
       "reasoning": "no auth/account surface discovered; adding common hidden API routes ..."},
      {"iteration": 3, "action": "detect", ...},
      {"iteration": 4, "action": "verify",
       "reasoning": "evidence gate: replay ... (verify-before-report rule)", ...},
      {"iteration": 5, "action": "stop",
       "reasoning": "coverage converged: ..."}
    ],
    "findings": [ ... ]
  }
}
```

```bash
python3 -m pytest -q          # 460 tests
python3 -m src.cli --version
```

The scanner runs fine without ffuf (link crawling still works) and without any AI key
(detection is fully rule-based; AI only reviews findings).

---

## Installation

```bash
git clone <your-repo-url>
cd AI-Powered-tool

# Python 3.11+ recommended
pip install -r requirements.txt

# Optional but recommended: ffuf for content discovery (stage 1)
#   Debian/Ubuntu: apt install ffuf     Kali: apt install ffuf
#   macOS: brew install ffuf            or: https://github.com/ffuf/ffuf/releases

# Verify the install
python3 -m pytest -q          # 460 tests
python3 -m src.cli --version
```

The scanner runs fine without ffuf (link crawling still works) and without any AI key
(detection is fully rule-based; AI only reviews findings).

---

## Quick start

```bash
# Basic full scan
python3 -m src.cli scan http://127.0.0.1:3000 --output-dir ./scan-results

# With ffuf content discovery + gentler throttling for fragile lab targets
python3 -m src.cli scan http://127.0.0.1:3000 \
    --use-ffuf --ffuf-delay 30 --ffuf-threads 2 --max-endpoints 60 \
    --wordlist wordlists/common.txt \
    --output-dir ./scan-results

# Authenticated scan (post-login routes) — prefer env vars, see below
AUTH_COOKIE='session=abc123; theme=dark' \
python3 -m src.cli scan http://127.0.0.1:3000 --output-dir ./scan-results

# Crawl only (writes endpoints.json, no detection)
python3 -m src.cli crawl http://127.0.0.1:3000 --use-ffuf --output-dir ./crawl-out

# Regenerate a report from an existing findings.json (no network)
python3 -m src.cli report ./scan-results/findings.json --target http://127.0.0.1:3000

# Same as above but skip AI review entirely
python3 -m src.cli scan http://127.0.0.1:3000 --no-ai --output-dir ./scan-results
```

**What you get** in the output directory:

| File | Contents |
|---|---|
| `endpoints.json` | every discovered endpoint (crawl + ffuf + JS) |
| `findings.json` | raw + AI-verified findings with evidence |
| `report.md` / `report.pdf` | the final human-readable report |

---

## Command reference

```
python3 -m src.cli [-v] {scan,report,crawl} [options]
```

Global: `-v` (debug logging), `--version`.

### `scan` — full pipeline (crawl + detect + AI + report)

| Option | Description |
|---|---|
| `url` | target URL, e.g. `http://localhost:8080` |
| `--stage {crawl,detect,report,full}` | run only part of the pipeline (default `full`) |
| `--output-dir DIR` | where artefacts are written (default `~/.ai-vuln-scan/scan-<timestamp>`) |
| `--use-ffuf` | run ffuf content discovery during crawl |
| `--wordlist PATH` | ffuf wordlist (path or bundled: `common.txt`, `api.txt`, `seclists/…`) |
| `--ffuf-delay MS` | politeness delay between ffuf requests (`-p`) |
| `--ffuf-threads N` | ffuf concurrency (`-t`); lower = gentler |
| `--max-endpoints N` | cap endpoints the detection stage probes (0 = unlimited) |
| `--no-wildcard-filter` | disable SPA catch-all suppression (see `scan --help`) |
| `--scope-allow HOST` | additional allowed host (repeatable; subdomains match) |
| `--scope-deny REGEX` | skip URLs matching regex (repeatable), e.g. `'logout\|\.pdf$'` |
| `--scope-paths PREFIX` | only allow paths under prefix (repeatable) |
| `--cookie 'k=v; k2=v2'` | Cookie header for authenticated scans |
| `--bearer TOKEN` | `Authorization: Bearer <token>` on every request |
| `--auth-header 'X-Key: v'` | arbitrary auth header (repeatable) |
| `--manual-endpoints URL…` | explicit endpoints instead of crawling (SPA targets) |
| `--no-ai` | disable AI analyzer + AI report augmentation |
| `--no-pdf` | skip PDF generation |
| `--ask` | prompt to confirm authorization before scanning |
| `--plugins-dir DIR` | load `*.py` detector/provider plugins |
| `--offline` | replay endpoints/findings from cache — no network |
| `--no-cache` / `--cache-dir DIR` | cache control |
| `--log-level LVL` / `--log-file F` / `--audit-log F` / `--json-logs` | logging control |

### `crawl` — discovery only

Same scoping, ffuf, auth, and cache options as `scan`; writes `endpoints.json`.

### `report` — reporting only

```
python3 -m src.cli report findings.json [--target URL] [--output-dir DIR] [--no-pdf] [--no-ai]
```

### `agent` — autonomous agentic scan (plan → probe → verify → report)

```
python3 -m src.cli agent URL [--planner auto|heuristic|llm] [--max-iterations N]
    [--manual-endpoints ROUTE ...] [--use-ffuf] [--wordlist FILE]
    [--ffuf-delay MS] [--ffuf-threads N] [--max-endpoints N]
    [--scope-allow HOST] [--scope-deny REGEX] [--scope-paths PREFIX]
    [--cookie C] [--bearer B] [--auth-header H] [--ask]
    [--no-verify] [--no-ai] [--no-pdf] [--no-cache] [--cache-dir DIR]
```

Same scoping, ffuf, auth, and cache options as `scan`, plus agent-specific ones:
`--planner` (LLM-driven, deterministic rules, or auto), `--max-iterations` (loop
budget), `--manual-endpoints` (seed routes the crawler can't see), and
`--no-verify` (skip the evidence gate). Writes `endpoints.json`, `findings.json`,
`report.md`/`report.pdf`, and **`agent_trace.json`** (the full decision trail).

---

## Using AI

The detection engine is **100% rule-based** — AI never decides whether something is a
vulnerability by itself. The AI layer plays three supporting roles:

1. **False-positive reduction** — for each finding it returns a verdict
   (`true_positive` / `false_positive` / `uncertain`) with a confidence score and a short
   justification. Verified results are stored in `findings.json`.
2. **WAF-bypass payload mutation** — when a probe looks blocked, AI proposes alternative
   payload encodings.
3. **Report writing** — AI augments the Markdown/PDF report with an executive summary and
   remediation guidance in plain language.

AI review is **ON by default**. Disable it with `--no-ai` (or set `AI_PROVIDER=none`).

### Configuration

Copy the template and fill in your keys:

```bash
cp .env.example .env
```

`.env` is loaded automatically (and never committed — it is in `.gitignore`). Prefer env
variables over CLI flags for anything secret.

### Provider setup

| Provider | Where to get a key | `.env` variables |
|---|---|---|
| **OpenAI** | https://platform.openai.com/api-keys | `AI_PROVIDER=openai`, `OPENAI_API_KEY=sk-…`, `OPENAI_MODEL=gpt-4o-mini` |
| **Anthropic** | https://console.anthropic.com/settings/keys | `AI_PROVIDER=anthropic`, `ANTHROPIC_API_KEY=sk-ant-…`, `ANTHROPIC_MODEL=claude-sonnet-4-5` |
| **DeepSeek** | https://platform.deepseek.com | `AI_PROVIDER=deepseek`, `DEEPSEEK_API_KEY=sk-…`, `DEEPSEEK_MODEL=deepseek-chat` |
| **Ollama** (local, free) | no key — run a local model | `AI_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://localhost:11434`, `OLLAMA_MODEL=llama3.2` |

**Example — DeepSeek:**

```bash
# .env
AI_PROVIDER=deepseek
DEEPSEEK_API_KEY=sk-your-key-here
DEEPSEEK_MODEL=deepseek-chat      # deepseek-reasoner (R1) also works
```

**Example — local Ollama (no cloud, no key):**

```bash
ollama pull llama3.2
# .env
AI_PROVIDER=ollama
OLLAMA_MODEL=llama3.2
```

Notes:
- `deepseek-reasoner` (R1) is supported first-class; it rejects OpenAI-style
  `response_format`, and the provider automatically falls back to plain JSON prompting.
- Optional per-provider base-URL overrides (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`,
  `DEEPSEEK_BASE_URL`) work for proxies/self-hosted gateways.
- Preview per-finding AI verdicts after a scan:

```bash
python3 -c "import json; fs=json.load(open('scan-results/findings.json'))['findings'];
[print(f\"{f.get('raw',{}).get('ai_verdict','—'):14s} {f['category']:16s} {f['url'][:60]}\")
 for f in fs]"
```

---

## Authenticated scanning

Post-login routes (account pages, baskets, admin panels) are invisible to unauthenticated
scans — and their absence of checks is exactly what BAC/IDOR detectors look for. Attach your
session to every request (crawl, probes, and ffuf discovery):

```bash
# .env (preferred — never appears in shell history or logs)
AUTH_COOKIE='session=abc123; theme=dark'
# or
AUTH_BEARER='your_token_here'
# or (repeatable)
AUTH_HEADER='X-Api-Key: your_key'

# equivalent CLI flags
--cookie 'session=abc123; theme=dark'
--bearer 'your_token_here'
--auth-header 'X-Api-Key: your_key'
```

> **Tip:** for a web app you log into with a browser, grab the `Cookie` header from
> DevTools → Network → any request → Request Headers, and paste it into `.env`.
> CLI flags override env vars; all three mechanisms can be combined.

---

## Environment variables

Everything is configurable via `.env` (see `.env.example` for the full annotated template):

| Variable | Default | Purpose |
|---|---|---|
| `AI_PROVIDER` | `openai` | `openai` \| `anthropic` \| `deepseek` \| `ollama` \| `none` |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | — / `gpt-4o-mini` | OpenAI credentials |
| `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL` | — / `claude-sonnet-4-5` | Anthropic credentials |
| `DEEPSEEK_API_KEY` / `DEEPSEEK_MODEL` | — / `deepseek-chat` | DeepSeek credentials |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `http://localhost:11434` / `llama3.2` | local Ollama |
| `AUTH_COOKIE` / `AUTH_BEARER` / `AUTH_HEADER` | empty | authenticated scanning (see above) |
| `HTTP_TIMEOUT` | `10` | request timeout (s) |
| `HTTP_VERIFY_TLS` | `1` | set `0` for self-signed lab certs |
| `CRAWL_MAX_DEPTH` | `3` | max crawl depth |
| `REQUEST_DELAY` | `0.5` | delay between requests (s) |
| `FFUF_WORDLIST` | bundled `common.txt` | default ffuf wordlist |
| `FFUF_DELAY_MS` / `FFUF_THREADS` | `0` / `10` | ffuf defaults (CLI overrides) |
| `MAX_DETECT_ENDPOINTS` | `0` (unlimited) | detection-stage endpoint cap |
| `SQLI_TIME_THRESHOLD` | `2.0` | seconds for time-based blind SQLi |
| `LOG_LEVEL` / `LOG_FILE` / `AUDIT_LOG` / `LOG_JSON` | — | logging defaults |

---

## Scope, safety & politeness

- **Authorize first** — `--ask` makes the tool prompt you before scanning; only ever scan
  systems you own or are contracted to test.
- **Scope controls** — `--scope-allow` (extra hosts), `--scope-deny` (regex skip),
  `--scope-paths` (path prefixes). The crawler never leaves the same-origin scope.
- **Politeness** — `REQUEST_DELAY`, `--ffuf-delay`, `--ffuf-threads`, `--max-endpoints`
  keep scans gentle on fragile lab targets.
- **Read-only probes** — active detection probes only send requests; they never modify or
  delete data.
- **SPA wildcard filtering** — by default ffuf discovery probes a random path and drops hits
  matching the catch-all `(status, size)` signature (fixes false positives on SPAs like Juice
  Shop that return 200 for every path). Disable with `--no-wildcard-filter` only if the
  target genuinely serves distinct content everywhere.
- **Secrets hygiene** — API keys live in `.env` (git-ignored); env vars are preferred over
  CLI flags so tokens never land in shell history; auth headers are redacted from logs,
  findings, and reports.

---

## Project layout

```
├── src/
│   ├── cli.py            # argument parsing, subcommands, flag → Settings wiring
│   ├── config.py         # Settings dataclass + .env loading
│   ├── pipeline.py       # stage orchestration (crawl → detect → analyze → report)
│   ├── orchestrator.py   # run orchestration, artefact I/O
│   ├── crawler.py        # link extraction, scope enforcement
│   ├── ffuf_runner.py    # ffuf subprocess wrapper, auth header injection
│   ├── http_client.py    # requests session (timeout, TLS, auth headers)
│   ├── ai_analyzer.py    # AI FP verdicts + confidence (provider registry)
│   ├── ai_providers/     # openai / anthropic / deepseek / ollama adapters
│   ├── detectors/        # 21 category detectors + base helpers + registry
│   ├── report_md.py / report_pdf.py
│   ├── scope.py, severity.py, rate_limit.py, cache.py, plugins.py, owasp.py …
├── tests/                # 41 test modules, 425 tests
├── wordlists/            # bundled wordlists (common, api, SecLists subsets)
├── .env.example          # annotated configuration template
└── pyproject.toml        # package metadata, console script `ai-vuln-scan`
```

---

## Development & tests

```bash
python3 -m pytest -q              # full suite: 425 tests
python3 -m pytest tests/test_cli.py -q   # single module
```

Every feature lands with tests first (red → green → refactor), then a commit, then a live
demo against a lab target. The detector registry contract keeps one detector per category,
with HTTP access only through the base helpers.

---

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

This tool is for **authorized security testing and education only**. You are responsible for
using it legally. Unauthorized scanning of systems you do not own or lack written permission
to test may be illegal in your jurisdiction. The author assumes no liability for misuse.
