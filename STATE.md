# AI-Powered Pentest Tool — State Handoff

## Status: Session 5 complete (reporting + full pipeline). Session 6 (hardening) is next.

---

## Test count (after S5)
- Total: **218 / 218 passing** (9.4s). Working tree clean.
- Session-5 additions: **79 tests**
  - test_severity.py (14) — category base scores, confidence penalty, evidence markers, AI-FP low-cap, adjacent-band bump for rich evidence, clamp 0-10, label bands, severity_summary counts
  - test_report_md.py (11) — header/target/tool, exec summary + severity counts, findings table, per-finding detail, table escaping of pipes, info band; write_markdown_report returns content
  - test_report_pdf.py (8) — reportlab: valid %PDF magic, multi-page, escapes/unicode, AI notes, write_pdf path
  - test_ai_report_writer.py (16) — augment_report (global exec summary + remediation_notes), no-provider/no-findings defaults, code-fence strip, invalid/non-dict JSON + provider-error fallbacks, evidence truncation, severity-total prompt; annotate_findings per-finding remediation/rationale, error isolation, existing-raw preservation, partial JSON
  - test_pipeline.py (14) — run_crawl_stage / run_detect_stage / run_report_stage / run_full_scan with injected FakeHTTPSession (offline); PipelineResult.to_dict; no-AI-degradation path
  - test_cli.py (24) — help/version/help-text, scan --stage full/crawl/detect/report, --output-dir, --no-pdf, --no-ai, report subcommand (missing file, alongside findings, no-pdf), crawl subcommand, auth abort, invalid URL, verbose flag

## Commits this session
- feat: CVSS-like severity scoring (Task 5.1)
- feat: Markdown report generator (Task 5.2)
- feat: PDF report generator via reportlab (Task 5.3)
- feat: AI report writer (exec summary + per-finding remediation) (Task 5.4)
- feat: end-to-end scan pipeline + CLI integration (Task 5.5)

## New files
- src/severity.py — CATEGORY_BASE dict, label bands, score_finding (base + confidence penalty + evidence-marker bonus + AI-FP cap) -> float + label, severity_summary
- src/report_md.py — ReportContext dataclass, generate_markdown, write_markdown_report
- src/report_pdf.py — reportlab Platypus generator: title/metadata, exec summary table, findings summary table, per-finding sections, methodology
- src/ai_report_writer.py — augment_report (global exec summary + remediation_notes via AI) + annotate_findings (per-finding ai_remediation + ai_rationale into Finding.raw)
- src/pipeline.py — run_crawl_stage, run_detect_stage, run_report_stage, run_full_scan; PipelineResult dataclass; _default_output_dir (~/.ai-vuln-scan/scan-<UTC timestamp>)

## CLI now live (src/cli.py)
- `scan <url> [--stage full|crawl|detect|report] [--output-dir D] [--no-pdf] [--no-ai] [--use-ffuf] [--wordlist W]`
  - full = crawl -> detect -> AI-analyze -> write endpoints.json, findings.json, report.md, report.pdf
- `report <findings.json> [--target URL] [--output-dir D] [--no-pdf] [--no-ai]`
- `crawl <url> [--output-dir D] [--use-ffuf] [--wordlist W]`

## Key design decisions (S5)
1. ReportContext bridges AI (augment_report) and renderers (report_md/report_pdf). Both markdown and PDF render from the same ctx + findings, so outputs always agree.
2. Severity is a deterministic CVSS-like heuristic: category base score probability → confidence penalty → evidence-marker bonus (ORA-xxx/db errors, XSS tags, SSRF/IDOR objects), clamped 0-10. AI-false-positive caps the score into Low/Info.
3. Per-finding AI remediation is stored in Finding.raw (ai_verdict/ai_reasoning/ai_confidence_adj/ai_false_positive from analyzer; ai_remediation/ai_rationale from report writer) and surfaced as "AI notes" in both reports.
4. Pipeline is linear and explicit per stage; each stage is independently callable/reusable (crawl-only, detect-only, report-only). Stage output files follow fixed names so stages compose.
5. FakeHTTPSession(request Session subclass) + monkeypatch Crawler.__init__ for 100% offline E2E tests — no network in the suite.
6. CLI resolves AI provider from Settings via get_provider(None) by default; add_flags: --no-ai uses None; factory returns None when unconfigured => reports still generate in detection-only mode. No crash without AI.

## Remaining (Session 6 — hardening)
- Rate limiting / polite crawling (request delay already configurable: request_delay)
- Scope enforcement (stay within target origin/path)
- Wordlist management (bundled common list; ffuf_wordlist config)
- Stealth (UA rotation, optional headless/proxy)
- Plugin architecture (registry of detectors/ai-adapters)
- Caching (+ offline replay of endpoints/findings)
- Structured logging (already: _configure_logging verbose; formalize LOG_LEVEL, log files)