# AI-Powered Pentest Tool — State Handoff

## Status: Session 9 (UX + discovery) COMPLETE. S9.1–S9.4 done & committed (321/321 tests).
### Latest commit: `134bf03` (S9.2) — bundle SecLists wordlists + multi-wordlist ffuf discovery + auto-confirm default.

## Test count (after S9)
- Total: **321 / 321 passing** (~60s). Working tree clean.
- S9 additions: 8 tests
  - test_cli: --ask opt-in gate; default auto-confirm (scan + crawl subcommand, gate must be SKIPPED)
  - test_orchestrator: default discovery runs all 3 bundled SecLists wordlists and merges hits
  - resolve_wordlist now resolves relative paths under bundled `wordlists/` (fixed multi-part `seclists/...` names)

## What S9 did
- **S9.1** Ownership prompt removed by default → auto-confirm (yes). Gadget re-enabled with `--ask`.
- **S9.2** Bundled SecLists lists into `wordlists/seclists/`:
  `raft-medium-directories.txt`, `raft-medium-files.txt`, `common-api-endpoints-mazen160.txt`.
  Discovery now runs ALL three (dirs + files + API) via `Settings.ffuf_wordlists`
  (override with `FFUF_WORDLISTS`, comma-separated).
- **S9.3** Discovery results feed straight into the full scan pipeline (crawl -> detect -> report);
  `CrawlOrchestrator.run` merges hits from every wordlist into endpoints.
- **Verified live:** `scan http://127.0.0.1:3000 --use-ffuf` (Juice Shop) ran all 3 wordlists in
  sequence, no prompt, discovered 10,590 endpoints, produced report.md/pdf.

---

## Test count (after S6)
- Total: **313 / 313 passing** (~56s). Working tree clean.
- Session-6 additions (this sprint): **95 tests** across new suites + existing growth:
  - S6.1 test_rate_limit.py — per-host token-bucket, burst cap, reset/trim
  - S6.2 test_scope.py — allowed hosts / deny patterns / path prefixes
  - S6.3 test_ffuf_wordlist.py — resolve_wordlist chain (explicit → setting → bundled)
  - S6.4 test_stealth.py — UA rotation per request, session proxy wiring
  - S6.5 test_plugins.py — fault-tolerant loader, register_provider validation, get_provider(name=)
  - S6.6 test_cache.py — ScanKey digest, save/load roundtrip, offline replay, write-through cache, CacheMissError
  - S6.7 test_logging.py — LOG_LEVEL env, JSON-lines formatter, file handler, audit trail, errors-swallowed
  - plus growth in test_config / test_cli / test_pipeline

## Commits this session (S6, feature branch-less on master)
- feat(S6.T1): per-host token-bucket RateLimiter wired into crawl + grab
- feat(S6.T2): scope enforcement (Scope class, crawler gating, CLI flags)
- feat(S6.T3): wordlist management (bundled common/api lists, resolve_wordlist, ffuf auto-resolution)
- feat(S6.T4): stealth (browser UA rotation per request, optional HTTP proxy)
- feat(S6.T5): plugin architecture (fault-tolerant loader, provider registration, PLUGINS_DIR/--plugins-dir)
- feat(S6.T6): scan cache + offline replay (endpoints/findings cache, ScanKey, --offline/--no-cache/--cache-dir)
- feat(S6.T7): structured logging (LOG_LEVEL, log file, JSON-lines), audit trail (AUDIT_LOG), CLI flags

## New files (S6)
- src/rate_limit.py — RateLimiter; per-host token bucket
- src/scope.py — Scope class + crawler gating
- src/ffuf_runner.py — subprocess ffuf wrapper (discovery was added earlier; wordlist resolution lives here/T3)
- src/cache.py — ScanCache filesystem store, ScanKey (sha256 digest), CacheMissError
- src/logging_setup.py — setup_logging, StructuredFormatter (JSON-lines), audit()/reset_logging()
- src/plugins.py — load_plugins(dir) fault-tolerant loader
- wordlists/common.txt (82), wordlists/api.txt (69)
- tests/test_rate_limit.py, test_scope.py, test_ffuf_wordlist.py, test_stealth.py,
  test_plugins.py, test_cache.py, test_logging.py

## CLI now live (src/cli.py)
- `scan <url> [--stage full|crawl|detect|report] [--output-dir D] [--no-pdf] [--no-ai]
   [--use-ffuf] [--wordlist W] [--scope-allow H] [--scope-deny RX] [--scope-paths P]
   [--plugins-dir D] [--offline] [--no-cache] [--cache-dir D]
   [--log-level L] [--log-file F] [--audit-log F] [--json-logs]`
- `report <findings.json> [--target URL] [--output-dir D] [--no-pdf] [--no-ai]`
- `crawl <url> [--output-dir D] [--use-ffuf] [--wordlist W] [--scope-*]`
- (built-in security) ownership confirmation prompt before every scan

## Key design decisions (S6)
1. **Scope (T2):** Scope class built from CLI allow/deny/path flags; crawler refuses off-origin + denied + disallowed-path URLs. Port bug fixed (netloc vs hostname) — scope compares normalized host netloc.
2. **Wordlists (T3):** bundled lists live in wordlists/; resolve_wordlist chain: explicit arg → settings.ffuf_wordlist → bundled common.txt, else FfufError. Returns absolute paths (ffuf needs them).
3. **Stealth (T4):** UA_POOL of browser-like User-Agents rotated per request behind settings.stealth_user_agents (default True); DEFAULT_USER_AGENT fallback; http_proxy applied at session.proxies; grab(settings) sets the chosen UA.
4. **Plugins (T5):** src/plugins.py loads every *.py in plugins_dir (skipping _private); central registry dict; @register_provider(cls); get_provider(settings, name=...) resolves plugin providers; provider classes must accept settings=None (constructor convention); one bad plugin cannot kill a scan — wrapped import errors.
5. **Caching/offline (T6):** ScanCache stores endpoints.json+findings.json under a digest key (target+use_ffuf+scope). Online scans write-through; `--offline` replays endpoints AND findings with zero network (no crawl/detect/AI). CacheMissError -> CLI rc=3 with helpful message. Cached files use the same wrapped format as save_results, so load_endpoints works on them.
6. **Logging (T7):** LOG_LEVEL/LOG_FILE/AUDIT_LOG/LOG_JSON env; CLI overrides. Audit trail always JSON-lines regardless of log_json, append-only, survives log rotation. audit() no-ops until setup_logging (library callers don't pollute home). Worker pools: audit never raises.

## Next / proposed Session 8 (detector breadth + SPA workflow)
- Vulnerability detection breadth (CSRF, SSTI, LFI/RFI, open redirect)
- Options/subcommands polish; colored/pretty CLI output
- Parallel endpoint detection (thread pool) + per-host rate-limit already in place
- Config file (TOML/YAML) in addition to env
- Pip package / console entrypoint
- Scan-persistence readback: `scan --from <dir>` to rebuild report from a prior run

## Session 8 (Juice Shop / SPA support) — DONE
**Problem:** User's Juice Shop scans produced 0 findings. Root causes (proven live):
1. SPA crawler blindness — Juice Shop is React; `/rest/*` APIs aren't in the HTML.
2. Detector strategy gap — SQLi was error-based only; Juice Shop does UNION-based
   injection and never leaks DB errors. XSS was reflected-only; Juice Shop XSS is stored.
**Fixes (T8.1–T8.2):**
- `src/detectors/sqli.py`: added UNION-based detection. Probes
  `<breaker> UNION SELECT <TOKEN>,<TOKEN>,...--` with increasing column count
  (1..UNION_MAX_COLUMNS=20), breakers `"'"`, `"')"`, `"))`, `'")`. Token-in-every-
  column technique; FP guard: raw `UNION SELECT` text in response = query echo -> bail.
- `--manual-endpoints` scan flag: replaces the crawl entirely with user-supplied
  routes (absolute URLs or `/path?param=`); Endpoint source=manual, params parsed
  from query string. This is the standard pentest approach for SPA targets.
**Verified live on running Juice Shop** (`http://127.0.0.1:3000/`):
`python3 -m src.cli scan http://127.0.0.1:3000/ --manual-endpoints
"/rest/products/search?q=" "/rest/user/whoami" ... --no-ai --no-cache`
-> finding: `SQL Injection (error-based)` conf=0.9, `')) UNION SELECT` 9 columns
echoed token (matches Products table schema). Old scanner could not produce this.
**Tests:** 318/318 (was 313; +3 UNION sqli, +2 manual-endpoints pipeline).
Commit tag: T8.5 (see git log).

## How to resume
1. Read STATE.md + memory note in system prompt.
2. Confirm the project folder + protocol (multisession-project-workflow: STATE.md handoff + per-task git commits).
3. Next task can be picked from "Next / proposed Session 8" or user direction.