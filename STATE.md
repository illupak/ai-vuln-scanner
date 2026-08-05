# PROJECT STATE — AI-Powered Web Vuln Scanner & Pentesting Assistant

> Read this file FIRST on every session resume. It is the canonical handoff point.

## Project
- Goal: CLI tool — input URL → crawl endpoints (ffuf + custom) → detect vulns (XSS/SQLi/IDOR/SSRF) → AI analyze (FP reduction, payload suggestions, mutation) → auto PDF pentest report with CVSS-like scoring.
- Folder: `/home/illupak/Projects/AI-Powered-tool/`
- Plan: `.hermes/plans/2026-08-06_012629-web-vuln-scanner.md`
- Active todo list lives in the Hermes `todo` tool (not a file).

## Decisions (locked)
- ffuf as subprocess for bruteforcing endpoints.
- Target scope: any URL BUT with ownership confirmation prompt before scanning.
- Authorized testing of own targets only. Confirmed.
- AI: provider-agnostic multi-provider — OpenAI / Anthropic / Ollama adapters, each with own key + active endpoint, swappable. Works in degraded mode without AI.
- Assumed context budget: ~40k tokens/session. Small verifiable steps.

## Open questions for user (need answers during build)
1. PDF lib: reportlab (richer) vs fpdf2 (simpler). Default: reportlab.
2. ffuf wordlist: ship small built-in `wordlists/` + allow custom. Default: yes.
3. Local test target: build a self-contained vulnerable Flask fixture app in `lab/` (recommended) vs use a VM (DC01/Juice Shop/DVWA). Default: build `lab/` fixture app.

## Progress
- Status: Session 1 — Task 1.1 (scaffold) IN PROGRESS.
- Completed: project decisions, plan saved, memory saved, todo list created, STATE.md created.
- In progress: create repo structure, venv, deps, git init.

## Next step (what to do on resume)
- Finish Task 1.1: verify `pytest` runs (0 tests, exit 0), `python -c "import requests"` works, .venv active, initial git commit made.
- Then Task 1.2: config module.

## Open decisions still pending
- User's actual AI API key(s) for real (optional for now — mock/provider-agnostic until Session 4).