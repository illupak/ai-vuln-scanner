# AI-Powered Web Application Vulnerability Scanner

A CLI tool that takes a URL, crawls endpoints, detects web vulnerabilities
(XSS, SQLi, IDOR, SSRF), uses AI to analyze findings / reduce false positives /
suggest and mutate payloads, and generates a PDF pentest report with CVSS-like
severity scoring.

## Status

Under active development. See `STATE.md` for current progress and the
implementation plan under `.hermes/plans/`.

## Authorization

This tool is for **authorized testing of your own targets only**. Every scan
requires an explicit ownership/authorization confirmation before it starts.

## Layout

- `src/` — package (scanner, ai, report, cli)
- `tests/` — pytest suite
- `lab/` — local vulnerable test app (fixture)
- `wordlists/` — ffuf wordlists
- `output/` — scan results, findings, reports (gitignored)

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
```