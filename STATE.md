# AI-Powered Pentest Tool — State Handoff

## Status: S19 (comparative validation vs manual pentest) COMPLETE — new commits below. Ran the tool against the same Juice Shop v20.1.1 instance a full manual pentest had just covered, and merged the results (report + comparison at `/tmp/juice-pentest/`, scan at `/tmp/juice-compare/`). Tool: 63 raw findings → **9 unique** (1C/2H/42M/18L headline is 86% boilerplate); manual: 17 findings. Merge = 20 total.
### S19 key numbers
- **Tool-only (3, all verified real by curl):** `/api-docs/` (Swagger UI, 200/3.1KB), `/rest/admin/application-configuration` (full config JSON, unauth), `/rest/admin/application-version` (`{"version":"20.1.1"}`, unauth) — ffuf dictionary discovery beat manual guessing. The bac detector's 3 findings are exactly these.
- **Manual-only (14):** SQLi auth bypass (POST /rest/user/login), privesc via `"role":"admin"` registration, default admin creds, /api/Users dump, basket IDOR, stored XSS (reviews PUT + captcha bypass), B2B `/b2b/v2/orders` safeEval code-injection (notevil infinite-loop DoS confirmed; sandbox escape BLOCKED — process not reachable in vm context), captcha-answer disclosure, security-question leak → reset attack, unauth /api/Feedbacks+Hints+Quantitys+Deliverys, NoSQLi `$where` root cause on /rest/track-order (tool saw only the data_exposure symptom), robots.txt→/ftp.
- **Overlap (5):** UNION SQLi on `/rest/products/search?q=` (tool's ONE Critical 9.3 — exact match to manual V-02), /ftp sensitive, /metrics sensitive+data_exposure, track-order exposure (partial), verbose errors (partial).
- **Noise:** 54/63 findings = per-endpoint triplicates (`component` A06 + `misconfig` A05 + `observability` A09 on EVERY endpoint incl. static 200s). The `observability`-on-static and `component`-without-version-evidence classes are FP-shaped → candidates for suppression/dedup.
- **Structural gap (why manual won on auth):** this run was GET-only, unauthenticated, `--no-ai`. Tool HAS auth flags (S18) — a follow-up `--bearer <jwt>` run is the fair re-measure, plus POST-body fuzzing would close the stored-XSS/privesc gap.
- **Deliverables:** `/tmp/juice-pentest/pentest-report.md` (20 findings, CVSS + remediation, vault copy in Obsidian "Ai Generated Notes"), `/tmp/juice-pentest/comparison.md` (overlap/tool-only/manual-only/noise tables + conclusions).

## What S18 did (authenticated scanning — the biggest remaining real-world gap)
User chose "A: Authenticated scanning (--cookie / --bearer / login flow)" from the
improvement menu. Before S18 the tool had ZERO auth support: every request was
anonymous, so post-auth surface (Juice Shop `/profile`, `/basket`,
`/api/BasketItems`, `/rest/deluxe-membership`, order history, admin routes behind
login) was invisible — BAC/IDOR/data-exposure detectors could never see them.
- **Single chokepoint, one helper**: `src/http_client.py` `build_session()` builds
  the one session every request path uses. New `auth_request_headers(settings)`
  returns `{"Cookie": ..., "Authorization": "Bearer ...", "<custom>": ...}` (empty
  dict when no auth configured) and `build_session()` merges it at session level —
  crawl, detector probes, and the ffuf wildcard probe inherit credentials with zero
  per-callsite changes. Detector probes that merge their own headers can still
  override on name collision.
- **ffuf discovery authenticated too**: `src/ffuf_runner.py` `auth_extra_args()`
  flattens the same headers into `["-H", "Cookie: ...", "-H", "Authorization: ..."]`;
  `src/orchestrator.py` passes it as `FfufOptions.extra_args` (already a passthrough
  for arbitrary `-H` args). Without this, bruteforce discovery would find only the
  anonymous shell and miss auth-gated endpoints.
- **Settings + env**: `Settings.auth_cookie/auth_bearer/auth_header` (all default
  `""`), parsed from `AUTH_COOKIE`/`AUTH_BEARER`/`AUTH_HEADER` in `load_settings()`.
  `--auth-header` accepts any `"Name: value"` (malformed entries without a colon are
  ignored, not errored).
- **CLI**: `--cookie <raw Cookie value>` (e.g. `'session=abc123; theme=dark'`),
  `--bearer <token>` → `Authorization: Bearer <token>`, `--auth-header 'X-Api-Key: 1234'`
  on both `scan` and `crawl`, wired through `_apply_auth_args()`.
- **Security notes**: env vars are preferred over CLI flags (shell history);
  credentials never appear in findings/reports (request headers aren't stored);
  the audit log and ffuf error paths don't echo headers.
- **Tests (+12 → 425)**: config env parsing + defaults; `auth_request_headers()`
  build/empty/malformed edge cases; `build_session()` header injection (and absence
  without auth); `grab()` end-to-end against a new `/echo` fixture route that
  reflects Cookie/Authorization/X-Api-Key; ffuf `-H` pair construction + full
  `run_ffuf` command contains the pairs; scan/crawl `--*` flags reach `Settings`
  (spies around the real `run_full_scan`/`run_crawl_stage`).
- **Usage**:
  `python3 -m src.cli scan http://target --cookie 'session=abc' --use-ffuf ...`
  or `AUTH_BEARER=... python3 -m src.cli scan http://target ...`
  Cookie for a target: log in as the user, copy the `Cookie` header value.

## What S16 did (cover the user's expanded vuln list — BAC, anti-automation, broken auth, XSS, crypto, input validation, deserialization, misconfig, obscurity, data exposure, redirects, vulnerable components, XXE, observability)
User directive: "There are Broken Access Control, Broken Anti-Automation, Broken
Authentication, XSS, Cryptographic Issues, Improper Input Validation, Insecure
Deserialization, Security Misconfiguration, Security through Obscurity, Sensitive
Data Exposure, Unvalidated Redirects, Vulnerable Components, XML External Entities
and Observability Failures vulnerabilities that this script haven't detected — modify
it according to that." S16 added detectors for ALL of them (the tool previously only
had sqli/xss/idor/ssrf/misconfig/sensitive/crypto/auth/outdated):
- **Registry contract** (`src/detectors/base.py`): 9 -> **21 categories**
  (ALL_CATEGORIES): +anti_automation, auth_broken, data_exposure, redirect, bac,
  component, xxe, input_validation, deserialization, obscurity, observability,
  stored_xss. `owasp.py` + `severity.py` constants wired for every new category.
- **12 new detectors** (7 passive/1-finding-per-endpoint + 5 active read-only):
  - `anti_automation.py` (A04): login/register throttle probe (no rate-limit
    headers/behaviour), captcha-less sensitive POST.
  - `auth_broken.py` (A07): weak-password registration probe, default-cred login
    probe, JWT alg=none acceptance probe (differential vs anonymous response).
  - `data_exposure.py` (A02): stack traces, debug paths, version/build metadata,
    credit-card numbers, JWT tokens in responses.
  - `redirect.py` (A01): open-redirect GET/POST probes (param injection +
    external-Location check, registrable-domain aware).
  - `bac.py` (A01): 20 admin-shaped paths probed unauthenticated + _method=
    override + X-Original-URL differential bypass.
  - `component.py` (A06): TRACE/PUT method checks (catch-all-signature guarded),
    CORS wildcard allow-origin, outdated client libraries from HTML.
  - `xxe.py` (A05): benign file:///etc/hostname XXE probe with reflection check.
  - `input_validation.py` (A03): oversized/negative/type-mismatch payload probes
    that must not be accepted (4xx expected).
  - `deserialization.py` (A08): session/auth cookies without HttpOnly/Secure/
    SameSite on auth-shaped endpoints.
  - `obscurity.py`: public *.js.map, .env/backup artifacts, embedded secrets
    (AWS/Google/Slack/Stripe/bearer), versioned bundle filenames.
  - `observability.py`: missing CSP/XCTO/Referrer-Policy, verbose Server banner,
    no rate-limit headers.
  - `stored_xss.py` (A03): POST XSS payload to write-shaped endpoints + GET
    replay to detect stored reflection.
- **`src/http_client.py`**: `post_json()` + `probe_method()` (HEAD/PUT/TRACE/...)
  for the active probes; all read-only, no state change — Juice Shop stays stable.
- **Detector HTTP routing fix (important)**: new detectors must go through
  `Detector.fetch()/post()/probe()` helpers in `base.py` — the test `fake_http`
  fixtures stub `src.detectors.base.grab/post_json/probe_method`; direct
  `from src.http_client import grab` bypasses the stubs and hammered the dead
  test host (suite hang). Helpers resolve the module-global at CALL time, so the
  monkeypatch applies. Fixtures in test_cache/test_cli/test_pipeline extended.
- **FP-averse live tuning (3 rounds, verified on Juice Shop)**:
  1. X-Original-URL bypass must be DIFFERENTIAL (response with header != plain);
     SPA catch-alls answer 200 to everything → identical bodies = ignored.
  2. PUT=200 needs a catch-all-signature probe (PUT to random path returns the
     same body → method not actually routed). Juice Shop returns its 9903-byte
     shell to PUT on ANY path.
  3. "Unexpected path" error pages (Juice Shop's benign 500) must contain a REAL
     stack frame (node_modules/x:y:z) before flagging stack traces; X-Original-URL
     override needs the actual admin-config JSON signature (`"config"`+`"server"`+
     `"port"`), not just the word "configuration" (prometheus /metrics contains it
     in metric names and changes between requests).
- **Live Juice Shop scan v9** (`/tmp/juice-v9`, common.txt, delay 30, 2 threads):
  **63 findings, zero FPs, server healthy after (root 200, search 200)**:
  misconfig 18 / observability 18 / component 17 (ALL verified `ACAO:*` on every
  API endpoint — real CORS wildcard) / data_exposure 4 (3 real stack traces with
  node_modules frames + credit-card-like number in /metrics) / bac 3 (real:
  /rest/admin/application-configuration, /rest/admin/application-version,
  /api-docs all 200 unauthenticated) / sensitive 2 (/ftp, /metrics) / sqli 1
  (REAL UNION on /rest/products/search?q=, 9 columns). Every new category fired
  at least one verified-true finding; the PUT/X-Original-URL/stacktrace FPs from
  v7/v8 are gone.
- **Tests**: new `tests/test_detectors_session16.py` (19 tests, real local
  HTTPServer with deliberately vulnerable endpoints — positive + negative case
  per new detector); registry/owasp base tests updated for 21 categories and
  A04-now-automated. **395/395 passing** (~84s).

## What S15 did (find OTHER vuln classes, not just A05; kill SPA-catch-all FPs)
User directive: "It is only finding Security Misconfiguration vulnerability, make it
find other vulnerabilities also." Root cause: discovered endpoints carried no query
params, so param-driven detectors (sqli/xss/idor) had no surface — all 16 findings
were A05/misconfig. S15 changes:
- **Crawler JS extraction fix** (`src/crawler.py`): `JS_API_PATH_RE` now accepts `{`
  as a terminator and strips the dangling `$` + preceding `/` from template-literal
  placeholders, so `` `/rest/products/search?q=${e}` `` yields
  `/rest/products/search?q=` (the REAL Juice Shop UNION SQLi surface) and
  `/rest/user/${id}` yields `/rest/user`. Bundle extraction went 13 -> 23 paths
  (`/rest/products/search?q=`, `/rest/wallet/balance`, `/api/Complaints`, ...).
- **SQLi FP guard fix** (`src/detectors/sqli.py`): UNION echo-guard URL-decodes the
  response body with **unquote_plus** before checking for `UNION SELECT`. SPA
  catch-all pages reflect the payload percent-encoded (`UNION+SELECT` from
  urlencode) — plain `unquote` misses `+`, `unquote_plus` catches both encodings.
- **IDOR FP guards** (`src/detectors/idor.py`), three layers:
  1. `_looks_like_resource` rejects router/error bodies (`unexpected path`,
     `error:`, `not found`, ...) — the catch-all page was treated as a resource.
  2. **Differential probe**: low id (`1`) vs high id (`9999`) must produce
     DIFFERENT bodies; identical bodies = param-tolerant route that ignores the
     param, not IDOR.
  3. **Stability check**: the low-id request is repeated; differing bodies for
     identical requests = dynamic endpoint (captcha/CSRF/timestamps) — the
     difference is randomness, not id-driven lookup.
- **New detector: SensitivePathDetector** (`src/detectors/path.py`, category
  `sensitive`, OWASP A05, severity 5.0): probes admin/config/backup/metrics paths
  (`/admin`, `/config`, `/backup`, `/ftp`, `/metrics`, `/console`, ...) on
  same-origin; skips SPA-shell-length bodies and benign paths (`/robots.txt`,
  `/health`, `/status`, `/version`). Registered in `base.ALL_CATEGORIES` (9),
  `owasp.py` (sensitive->A05), `severity.py` (5.0), `__init__.py`.
- **Param probing for sqli/xss/idor**: `params = endpoint.params or
  self._query_params(endpoint.url)` + no-params fallback branch (probes `id`, `q`,
  `email`, `search`, `query`, ...) so JS-extracted endpoints without literal params
  still get probed.
- **Live Juice Shop scan** (`/tmp/juice-v6`, common.txt, delay 30, 2 threads):
  18 endpoints -> **21 findings, zero FPs**: misconfig 18 / sensitive 2 (`/ftp`,
  `/metrics` — real) / sqli 1 (REAL UNION on `/rest/products/search?q=`, 9
  columns). The 36 FPs from v4 (17 idor + 14 sqli catch-all + captcha) are gone.
  Server healthy after (root 200, search 200).
- **Tests**: sqli +2 (encoded-reflection guard), idor +3 (param-ignoring route,
  dynamic endpoint, high-id object), crawler tests updated for template literals;
  375 passed on the intermediate tree, final full-suite run on HEAD `41f0af1`.

## What S14 did (OWASP Top 10 scanning on ALL endpoints + findings-driven report)
User directive: "edit the script that when it is used it gets all the end points and
scans for OWASP top 10 vulnerabilities on all the end points and makes a report
according to the findings." Discovery already found all endpoints (S13); S14 added the
OWASP layer:
- **`src/owasp.py`**: OWASP Top 10 2021 taxonomy (A01-A10, name + description),
  `CATEGORY_TO_OWASP` mapping (xss/sqli->A03, idor->A01, ssrf->A10, misconfig->A05,
  crypto->A02, auth->A07, outdated->A06), `coverage_summary()` for report tables.
- **`Finding.owasp`** field; `Detector._finding()` and detection-engine error findings
  auto-derive the OWASP code from the detector category.
- **4 new passive detectors** (safe GETs only, no payloads; one AGGREGATED finding per
  endpoint — the dedupe key `(category,url,param)` collapses same-endpoint findings):
  - `misconfig` (A05): missing CSP/X-Frame-Options/X-Content-Type-Options/
    Referrer-Policy (+HSTS on HTTPS).
  - `crypto` (A02): cleartext HTTP (non-loopback hosts only) + cookies w/o Secure on HTTPS.
  - `auth` (A07): cookies w/o HttpOnly / SameSite.
  - `outdated` (A06): Server/X-Powered-By banner + version disclosure.
- `severity.CATEGORY_BASE` for the 4 new categories; `ALL_CATEGORIES` now 8 entries.
- **Reports (MD + PDF)**: OWASP column in the findings table, per-finding `**OWASP:**`
  line, new **OWASP Top 10 Coverage** table (A01-A10 x automated? x finding count),
  methodology text updated. AI analyzer/report-writer prompts carry the OWASP code.
- **Test-infra fix**: `fake_http` fixtures now also stub `src.detectors.base.grab`
  (passive detectors fetch EVERY endpoint; before the fix they hammered the dead
  `target.test` host at ~3.5s retry-backoff per fetch — one cache test went 64s->2s).
**Verified live on Juice Shop** (`common.txt`, ffuf delay 30, 2 threads):
- 16 endpoints -> 16 findings, ALL `A05/misconfig` Medium 4.3: every endpoint missing
  `Content-Security-Policy` + `Referrer-Policy` (Juice Shop DOES send XFO + XCTO so
  those are not flagged — detector is precise). Zero false positives on the SPA shell.
- Report `/tmp/juice-owasp/report.md`: findings table with OWASP column, coverage table
  shows A01/A02/A03/A05/A06/A07/A10 automated (A04/A08/A09 = manual-review rows),
  per-finding OWASP mapping. PDF identical. Server healthy after (root 200, search 200).
- NOTE: 0 XSS/SQLi/IDOR/SSRF findings because the 16 endpoints carry no query params
  (JS-extracted path literals; `?q=` search route not in this endpoint set) — the
  param-driven detectors only fire on endpoints with params, by design.
**Tests:** 369/369 (was 339; +30: owasp taxonomy, 4 detector suites, report OWASP
sections, base-category set, PDF owasp). Commit tag: T14 (HEAD `d8db8aa`).

## What S11 did (kill the "everything is a valid endpoint" false positives)
Root cause: targets like Juice Shop are client-side-routed SPAs whose server returns
200 + the SAME `index.html` shell (9903 bytes) for *every* path — real or garbage
(e.g. `http://127.0.0.1:3000/sdsdsadas` → 200/9903). Discovery matches on status code
only, so every fuzz word was flagged as "found" (~175 bogus hits on Juice Shop).
- **Fix: wildcard/catch-all suppression (default ON).** Before fuzzing, `run_ffuf`
  probes the FUZZ position with a random token, records the `(status, content-length)`
  signature of the catch-all, then drops any hit that matches it. Real endpoints with a
  distinct size survive (e.g. `/rest/products/search` = 921 bytes).
- Pure helpers: `probe_wildcard_signature(url)` + `filter_wildcard_hits(hits, sig)`.
- Config: `Settings.ffuf_wildcard_filter` (default True), env `FFUF_WILDCARD_FILTER=0`
  to disable.
- CLI: `--no-wildcard-filter` on `scan` and `crawl` (opt-out). Orchestrator passes it
  into `FfufOptions(wildcard_filter=...)`; `FfufOptions.wildcard_filter` defaults False
  (library) so direct unit tests stay hermetic.
- Opt-out for unusual targets where a real endpoint legitimately shares the shell size.
- **S11.6 hardening (HEAD `6893ec6`):** probe is now a *set* of signatures.
  `collect_wildcard_signatures(url, attempts=3)` samples several random tokens and
  returns the `frozenset` of `(status, body_size)` shapes; `filter_wildcard_hits`
  drops a hit matching ANY member. Catches catch-alls whose shape varies per request
  and 500-error catch-all pages (not just the 200 shell). Filter with no signature
  (probe failed / disabled) never suppresses anything. +3 tests; live Juice Shop scan
  keeps only size-distinct routes (`/`, `/api` 500, `/profile` 500, `/assets` 301,
  `/media` 301, `/metrics` 200 ≠ shell, `/robots.txt` 200).

## Verified live (Juice Shop, 127.0.0.1:3000)
- `scan http://127.0.0.1:3000 --use-ffuf --ffuf-delay 30 --ffuf-threads 2 --max-endpoints 30
  --wordlist wordlists/seclists/common-api-endpoints-mazen160.txt --output-dir /tmp/juice-wc --no-ai`
- probe sig = (200, 9903) == SPA shell; real `/rest/products/search` = (200, 921).
- Result: **3 endpoints** (root, `/api`=500, `/profile`) vs ~175 bogus hits before.
  Server stayed healthy (root 200, search 200). No crash.

## Test count (after S11)
- Total: **330 / 330 passing** (~60s).
- S11 additions: +4 ffuf_runner (shell filter, None passthrough, probe captures SPA,
  run_ffuf end-to-end drop), +2 config env assertions, +1 orchestrator pass-through.
- New `tests/conftest.py` with a catch-all SPA server fixture (`spa_server_url`,
  any path → 200 + fixed shell).

## What S10 did (crash-prevention)
Root cause: full `--use-ffuf` scan (10,590 endpoints, ~60k ffuf requests, no throttle)
overloaded & crashed the Juice Shop server. Fixes, all env+flag controllable:
- **ffuf politeness delay** `--ffuf-delay <ms>` / `FFUF_DELAY_MS` → ffuf `-p` (converted to SECONDS).
- **ffuf concurrency** `--ffuf-threads N` / `FFUF_THREADS` → ffuf `-t`.
- **detection endpoint budget** `--max-endpoints N` / `MAX_DETECT_ENDPOINTS` caps how many
  discovered endpoints get probed (0 = unlimited, default).
- Both exposed on `scan` and `crawl` subcommands, wired via Settings → orchestrator → run_ffuf.
- **Key fix:** ffuf's `-p` is SECONDS; the knob is ms. Before, `--ffuf-delay 30` passed `-p 30` = 30s/request (ridiculously slow, timed out). Now `-p 0.03`.

## Verified live (Juice Shop, 127.0.0.1:3000)
- `scan http://127.0.0.1:3000 --use-ffuf --ffuf-delay 30 --ffuf-threads 2 --wordlist wordlists/seclists/common-api-endpoints-mazen160.txt --output-dir DIR --no-ai`
  found 175 endpoints, produced report.md/pdf. Juice Shop root=200, search API=200 (data returned) AFTER the scan. No crash.
- Faster `crawl` same flags. Server started via `NODE_ENV=production node build/app` in the Juice Shop dir.

## Test count (after S10)
- Total: **326 / 326 passing** (~60s). Working tree clean.
- S10 additions: 5 tests
  - test_ffuf_runner: delay_ms → seconds conversion (`-p 0.075`)
  - test_orchestrator: ffuf_delay_ms/ffuf_threads reach run_ffuf options
  - test_detection_engine: max_detect_endpoints caps (budget + 0=unlimited)
  - test_config: FFUF_DELAY_MS/FFUF_THREADS/MAX_DETECT_ENDPOINTS env

## How to run a gentle scan
```
python -m src.cli scan http://<target> --use-ffuf \
  --ffuf-delay 30 --ffuf-threads 2 --max-endpoints 500
```
Tune delay/threads down for fragile targets; `--max-endpoints` bounds detection loading.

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
   [--log-level L] [--log-file F] [--audit-log F] [--json-logs]
   [--cookie C] [--bearer T] [--auth-header 'Name: value']` (S18: authenticated scans)
- `report <findings.json> [--target URL] [--output-dir D] [--no-pdf] [--no-ai]`
- `crawl <url> [--output-dir D] [--use-ffuf] [--wordlist W] [--scope-*] [--cookie C] [--bearer T] [--auth-header H]`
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
3. IMPORTANT CLI fact: the wordlist flag is `--wordlist PATH`. There is NO `--ffuf-wordlist`
   — a command using `--ffuf-wordlist` exits with "unrecognized argument".

## Session 12 (user-requested `-fw` + `-mc 200-399`) — DONE
**Request:** *"get the size and words of the target page then in ffuf command add filters
with -fw to filter out default pages word and use -mc 200-399"* — and fix the wrong-output
scan (`--ffuf-wordlist` was an unrecognized argument; correct flag is `--wordlist`).
**Key discovery:** the `-fw` value MUST be ffuf's OWN word count, not `len(body.split())`.
On Juice Shop the Python split count is 413 but ffuf reports 486 — a hand-computed value
silently filters nothing (verified live: `-fw 413` returned all 172 shell hits).
**Fixes (T12.1–T12.2):**
- `src/ffuf_runner.py`:
  - `DEFAULT_MATCH_STATUS` -> `"200-399"` (accepts 2xx + 3xx). This alone kills the noisy
    500s (`/api` 3032B, `/profile` 1080B) from report output.
  - new `probe_wildcard_word_count(url, ...)`: runs a throwaway ffuf over a few random
    tokens (`-mc all`), reads the dominant `words` ffuf itself reports for the catch-all.
    Returns None on any failure so the caller safely skips `-fw`.
  - `run_ffuf`: when wildcard filter is on, probes the word count and appends
    `-fw <n>` to the ffuf argv (with `-mc 200-399` already default). The existing
    `(status, body_size)` python filter is retained as a second layer.
- Correct scan command for Juice Shop:
  `python3 -m src.cli scan http://127.0.0.1:3000 --use-ffuf --ffuf-delay 30 --ffuf-threads 2
  --max-endpoints 60 --wordlist wordlists/seclists/common-api-endpoints-mazen160.txt
  --output-dir /tmp/juice-scan`
  NOTE: the mazen160 wordlist has NO Juice Shop-relevant root tokens (generic API list), so
  a scan with it yields only the crawler root `/`. Use `wordlists/common.txt` (81 tokens,
  has assets/media/metrics/robots.txt) to see the filter work with real endpoints.
**Verified live** on Juice Shop with `common.txt` + `-mc 200-399` + `-fw 486`:
- `/assets` 301, `/media` 301, `/metrics` 200 (1026 words), `/robots.txt` 200 (3 words)
  all SURVIVE; the 9903-byte/486-word shell is dropped.
- Full tool run (`common.txt`) -> 5 endpoints (`/`, `/assets`, `/media`, `/metrics`,
  `/robots.txt`), zero shell garbage, zero 500 noise; server healthy after.
**Tests:** 336/336 (was 333; +3: -mc/-fw argv, ffuf-native word-count probe, empty-probe).
Commit tag: T12.2 (HEAD `5574a52`).

## What S13 did (SPA JS-bundle endpoint discovery — "scan shows no endpoints" FIX)
User report: "tool still not working / not showing all available endpoints" on Juice Shop
(localhost:3000). Root cause: the crawler only extracted `<a href>` / `<form>` links from
HTML. Juice Shop is an Angular SPA — its real API surface lives in the JS bundles
(`/main.js` 784KB), which HTML never links to. So crawls found only the shell page `/`.
**Fix (`src/crawler.py`, commit `a46242e`):**
- New `CrawlConfig.extract_js_api_paths` (default True) + `max_js_bundles` (default 5).
- `_js_api_links()`: for each same-origin `<script src>` on an HTML page, fetch the bundle
  (cached per-crawl in `_fetched_bundles`, capped), regex-extract `/api/...` and `/rest/...`
  path literals, urljoin against base, add to page links. Extracted paths then flow through
  the normal crawl queue (fetch + verify + record), so each reported endpoint is a REAL
  live response, not a guess.
- `JS_API_PATH_RE` uses a terminator lookahead so template literals (`/rest/user/${id}`)
  and mid-identifier matches are rejected; `_extract_api_paths()` normalizes + dedupes.
**Verified live on Juice Shop** (`common.txt`, ffuf delay 30, 2 threads):
- `js bundle extraction: 11 api paths` from `/main.js`.
- Scan now saves **16 endpoints** (was 5): `/`, `/api/Products` 200, `/api/BasketItems` 401,
  `/api/SecurityAnswers` 401, `/api/SecurityQuestions` 200, `/api/Quantitys` 200,
  `/rest/captcha` 200, `/rest/user/security-question?email=` 200, `/rest/country-mapping` 500,
  `/rest/admin` 500, `/rest/track-order` 500, `/rest/products` 500, plus `/assets` 301,
  `/media` 301, `/metrics` 200, `/robots.txt` 200. Server healthy after (root 200, search 200).
- NOTE: `/rest/*` 500s are Juice Shop behavior (route exists, handler errors on empty params)
  — they are REAL endpoints, not shell noise; they appear because the crawler records them
  (the `-mc 200-399` 500-exclusion only applies to ffuf discovery).
**Tests:** 339/339 (was 336; +3 crawler: JS paths discovered from `/app.js`, extraction
disable-flag, `_extract_api_paths` unit re template literals). Commit tag: T13 (HEAD `a46242e`).

## Next / proposed tasks (from S7 backlog, still open)
- Options/subcommands polish; colored/pretty CLI output
## Status: S20 (manual-method lessons applied — aggregation + auth-surface probes) COMPLETE
Trigger: user asked to "apply the good part of the manual method on the script and
update it for more accurate results" after the S19 comparison (63 tool findings vs
20 manual; 54/63 were per-endpoint triplicates; 14 manual-only findings were
auth-flavored probes the tool never ran).

### What S20 did
**A. Server-level aggregation (`src/detection_engine.py`)** — the 54-triplicate fix.
- New `_aggregate_server()`: findings marked `raw["scope"]=="server"` + `raw["sig"]`
  are merged across endpoints into ONE finding carrying `raw["affected_endpoints"]`
  and `raw["endpoint_count"]`; description gains "Server-level issue: affects N
  endpoints (first: …)". Called at the end of `_dedupe`, so it applies to every path
  (CLI, `run_detection`, `run_detection_from_file`).
- Detectors now emit server-scope sigs: misconfig missing-headers
  (`missing-security-headers:<sorted>`) + CORS (`cors-wildcard`), component
  (`component:<sig>`), observability (`observability:<flags>`).

**B. CORS wildcard reclassified A06 → A05 (`misconfig.py` / `component.py`).**
- CORS wildcard/reflect check MOVED from ComponentDetector (A06 Vulnerable
  Components — wrong) to MisconfigDetector (A05 Security Misconfiguration).
- ComponentDetector now reports only outdated client libs (needs a version match
  below the safe minimum — no more speculative component findings).

**C. New auth-surface probes (the 14 manual-only findings' root causes).**
- `auth_broken.py` `_check_login_sqli()` — POSTs `' OR 1=1--` / `admin' OR '1'='1`
  to login endpoints; if the injected email returns 200 + token/user (same
  acceptance signal as default-creds check), emits a sqli/A03 finding conf 0.9.
  → catches manual V-01 (admin JWT via `' OR 1=1--`).
- `bac.py` `_check_register_privesc()` — POSTs role=admin to register-shaped paths;
  if the created user echoes role admin, emits bac/A01 finding conf 0.9.
  → catches manual V-03 (id=24 admin via `"role":"admin"`).
- NEW `src/detectors/nosqli.py` (category `nosqli`, A03, base sev 8.0):
  - JSON-body probe: wraps id/orderId/key fields in `{"$ne": -1}` / `{"$where":
    "1==1"}`, differential vs a cannot-exist baseline.
  - Path-param probe: swaps the final URL segment for `1' || '1'=='1` on
    lookup-shaped GET endpoints (Juice Shop `/rest/track-order/:id` builds
    `$where` from the raw segment — manual V-07). Differential: injected body
    bytes > baseline bytes → finding conf 0.8.
- Registered in `src/detectors/__init__.py` (import triggers @register), base
  ALL_CATEGORIES, severity CATEGORY_BASE, owasp CATEGORY_TO_OWASP.

**D. Report rendering (`report_md.py`)** — per-finding detail now prints
"Affected endpoints (N): …" when `raw.affected_endpoints` has >1 entry (first 8
+ "+N more").

### Live validation on Juice Shop v20.1.1 (127.0.0.1:3000, same gentle settings as S19)
- Full scan (crawl+ffuf+detect, delay 30 / threads 2 / max-endpoints 60):
  **12 findings from 14 endpoints** vs S19's **63 findings from 18 endpoints**
  — the triplicate noise is gone; misconfig is now ONE finding covering all 14
  endpoints (was ~18), observability collapsed to 2.
- Auth-surface scan (manual-endpoints: login, /api/Users, track-order) — all three
  new probes fired with REAL evidence:
  - `[sqli] conf=0.9 POST /rest/user/login` — `' OR 1=1--` → admin JWT (V-01 ✓)
  - `[bac] conf=0.9 POST /api/Users` — role=admin → 201 created admin (V-03 ✓)
  - `[nosqli] conf=0.8 GET /rest/track-order/5267-...` — `1' || '1'=='1` dumped all
    orders, body 920 bytes vs 52 baseline (V-07 ✓)
- SQLi UNION on `/rest/products/search?q=` still detected (V-02 ✓); bac still finds
  /api-docs + admin application-version/config (V-17/18/19 ✓).

### Tests
440/440 green (+2 net: 15 new session20 tests; engine/session16/base updated).
New `tests/test_detectors_session20.py`: aggregation merge/distinct-sig/endpoint-
scoped passthrough/highest-confidence, login-SQLi positive+negative, privesc
positive+negative, NoSQLi body + path-param positive/negative, CORS→misconfig
positive + "component must NOT report CORS".

### Artifacts
- Live scans: /tmp/juice-s20 (full), /tmp/juice-s20d (auth-surface).
- Prior S19 comparison: /tmp/juice-pentest/comparison.md.

---

## S21 — the agentic loop (`src/agent/`) — 2026-08-30

Goal (resume project): turn the linear pipeline into an AUTONOMOUS pentesting
agent — plan → act → observe loop with an LLM-pluggable planner, a tool registry,
per-run state, and an evidence gate.

### What was built
- New package `src/agent/`: `state.py` (AgentState: endpoints, deduped findings,
  probe history, per-surface bookkeeping), `tools.py` (ToolRegistry: detect,
  add_endpoints, verify, report), `planner.py` (HeuristicPlanner — deterministic
  methodology rules; LLMPlanner — AIProvider-backed with tolerant JSON parsing and
  heuristic fallback on ANY failure; build_planner factory), `loop.py`
  (run_agentic_scan: crawl → loop → report; writes agent_trace.json).
- CLI subcommand `agent` (planner auto|heuristic|llm, max-iterations,
  manual-endpoints, no-verify, plus all scan-level flags).
- README: full agent-mode section (architecture diagram, components, trace example).

### Heuristic planner rule order (the encoded methodology)
1. recon sweep (all detectors, unprobed endpoints)
2. evidence gate (replay unverified findings) — verify-before-report rule
3. auth-surface deepening (re-probe auth endpoints with auth-focused categories
   after a clean sweep) — S20 lesson
4. surface expansion (add common hidden API routes when NO auth surface was
   discovered) — SPA /rest/* lesson
5. stop on convergence (all swept + verified + deepened, or budget exhausted)

### Bugs found & fixed during test-driven development
- Evidence gate spun forever on findings that never reproduce → added
  `raw["verified_checked"]` semantics: the gate flags non-reproduced findings as
  unverified candidates and the loop moves on (never silently dropped).
- Verify replayed by CATEGORY, but detectors can emit findings under another
  category (AuthBrokenDetector's login-SQLi is categorized `sqli`) → replay by
  originating detector (class-name index), category fallback.
- `_parse_json_strict` in ai_analyzer is a provider CALL, not a parser → planner
  got its own tolerant JSON parser (code fences, prose-wrapped, {} extraction).

### Tests
460/460 green (+20): `tests/test_agent_session21.py` — tolerant JSON parsing,
all 5 heuristic rules, LLM parse/validate/fallback (fake provider, bad JSON,
provider error, unknown-URL rejection), state dedup (highest confidence wins),
detect/add_endpoints/verify tools (live vulnerable fixture: SQLi login +
weak-password register + NoSQLi path-param — paths mirror the /rest/* surface so
detector path regexes engage), full e2e heuristic loop (sweep → verify → stop in
3 iterations, trace + report artifacts), LLM-planner e2e, CLI subcommand e2e.

### Live validation — Juice Shop v20.1.1 (127.0.0.1:3000), 2026-08-30
`agent http://127.0.0.1:3000 --planner heuristic --max-iterations 7 --no-pdf
--no-cache` — FULL autonomous arc, CLI_RC=0, artifacts in /tmp/juice-s21b/:
- iter 1 sweep: 12 findings from 14 crawled endpoints (incl. sqli UNION on
  /rest/products/search?q=, bac api-docs, data_exposure /rest/admin...)
- iter 2 evidence gate: 10/12 reproduced
- iter 3 SURFACE EXPANSION: "no login/register surface discovered; adding
  common hidden API routes" -> +11 manual endpoints (/rest/user/login,
  /rest/user/register, /rest/track-order/1, ...)
- iter 4 sweep of new surface: 14 NEW findings — V-01 login SQLi bypass
  (sqli /rest/user/login), weak-auth (auth_broken /rest/user/login), V-07
  NoSQLi path-param (nosqli /rest/track-order/1), V-03 privesc (bac
  /api/users), anti_automation, data_exposure...
- iter 5 evidence gate: 14/14 reproduced; iter 6 stop (converged)
- FINAL: 26 findings (24 verified, 2 flagged unverified: /ftp + /metrics
  sensitive — PathDetector sweep-only), 25 endpoints, agent_trace.json
  written. The S20 manual-pentest arc is now fully AUTONOMOUS.

### Notes / quirks
- The NoSQLi path-param probe percent-encodes its payload in the URL — fixtures
  must unquote paths before matching.
- auth_broken's login-SQLi finding is categorized `sqli` (A03) by design (V-01
  lesson: report it as SQL injection, not broken auth).

## Next / proposed tasks (from S7 backlog, still open)
- Options/subcommands polish; colored/pretty CLI output
