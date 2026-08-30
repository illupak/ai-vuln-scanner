"""Command-line entry point for the AI vuln scanner.

Wires together every stage: crawl -> detect -> AI analysis -> reports.
Subcommands:
  scan <url> [--stage full|crawl|detect|report] [--output-dir DIR]
  report <findings.json> [--output-dir DIR] [--no-pdf]
  crawl <url> [--output-dir DIR]
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

from src.cache import CacheMissError
from src.config import ConfigError, Settings, load_settings
from src.pipeline import (
    run_crawl_stage,
    run_detect_stage,
    run_full_scan,
    run_report_stage,
)
from src.url_utils import confirm_authorization, parse_and_normalize

__version__ = "0.1.0"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai-vuln-scan",
        description="AI-Powered Web Application Vulnerability Scanner & Pentesting Assistant.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="enable debug logging",
    )
    sub = p.add_subparsers(dest="command", required=False)

    scan = sub.add_parser("scan", help="crawl + detect + analyze (full or staged)")
    scan.add_argument("url", help="target URL (e.g. http://localhost:8080)")
    scan.add_argument(
        "--stage",
        choices=["crawl", "detect", "report", "full"],
        default="full",
        help="which stage(s) to run (default: full)",
    )
    scan.add_argument(
        "--output-dir", default=None,
        help="where to write artefacts (default: ~/.ai-vuln-scan/scan-<timestamp>)",
    )
    scan.add_argument(
        "--no-pdf", action="store_true",
        help="skip PDF generation in the report stage",
    )
    scan.add_argument(
        "--no-ai", action="store_true",
        help="disable AI analyzer + report augmentation",
    )
    scan.add_argument(
        "--use-ffuf", action="store_true",
        help="also run ffuf content discovery during crawl",
    )
    scan.add_argument(
        "--ask", action="store_true",
        help="prompt to confirm authorization before scanning "
             "(default: auto-confirmed / yes)",
    )
    scan.add_argument(
        "--manual-endpoints", nargs="*", default=None, metavar="URL",
        help="explicit endpoints/API routes to scan instead of crawling "
             "(repeatable, e.g. /rest/products/search?q= OR full URL). "
             "Use for SPA/React targets where link-crawling finds nothing.",
    )
    scan.add_argument(
        "--wordlist", default=None,
        help="ffuf wordlist path or bundled name (common.txt, api.txt); "
             "defaults to FFUF_WORDLIST or bundled common.txt",
    )
    scan.add_argument(
        "--ffuf-delay", type=int, default=None,
        help="ffuf politeness delay in ms between requests (-p). Helps avoid "
             "crashing fragile targets during bruteforce. "
             "(default: FFUF_DELAY_MS or 0)",
    )
    scan.add_argument(
        "--ffuf-threads", type=int, default=None,
        help="ffuf concurrency/threads (-t). Lower = gentler the target. "
             "(default: FFUF_THREADS or 10)",
    )
    scan.add_argument(
        "--max-endpoints", type=int, default=None,
        help="cap how many discovered endpoints the detection stage probes "
             "(0 = unlimited). Bounds load against huge discovery surfaces. "
             "(default: MAX_DETECT_ENDPOINTS or 0)",
    )
    scan.add_argument(
        "--no-wildcard-filter", action="store_true",
        help="disable SPA/catch-all suppression. By default ffuf discovery "
             "probes the target with a random path and drops hits matching the "
             "(status, size) signature any unknown path returns (fixes false "
             "positives on SPAs like Juice Shop that 200 every path). Turn "
             "this off only when the target legitimately serves distinct "
             "content at every path.",
    )
    scan.add_argument(
        "--scope-allow", action="append", default=[],
        help="additional allowed host (repeatable); subdomains of it match",
    )
    scan.add_argument(
        "--scope-deny", action="append", default=[],
        help="regex of URLs to skip (repeatable), e.g. 'logout|\\\\.pdf$'",
    )
    scan.add_argument(
        "--scope-paths", action="append", default=[],
        help="path prefix to allow (repeatable); other paths are skipped",
    )
    scan.add_argument(
        "--cookie", default=None,
        help="raw Cookie header value for authenticated scans, e.g. "
             "'session=abc123; theme=dark'. Sent on every request "
             "(crawl, probes, ffuf discovery). Also: AUTH_COOKIE env.",
    )
    scan.add_argument(
        "--bearer", default=None,
        help="bearer token for authenticated scans -> "
             "'Authorization: Bearer <token>'. Also: AUTH_BEARER env.",
    )
    scan.add_argument(
        "--auth-header", default=None,
        help="arbitrary request header for authenticated scans, e.g. "
             "'X-Api-Key: 1234' (one flag per header). Also: AUTH_HEADER env.",
    )
    scan.add_argument(
        "--plugins-dir", default=None,
        help="directory of *.py detector/provider plugins to load",
    )
    scan.add_argument(
        "--log-level", default=None,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="override LOG_LEVEL for this run",
    )
    scan.add_argument(
        "--log-file", default=None,
        help="write application logs to this file (default: ~/.ai-vuln-scan/scanner.log)",
    )
    scan.add_argument(
        "--audit-log", default=None,
        help="append structured JSON audit events to this file "
             "(default: ~/.ai-vuln-scan/audit.jsonl)",
    )
    scan.add_argument(
        "--json-logs", action="store_true",
        help="emit structured JSON-lines logs (console + file) instead of text",
    )
    scan.add_argument(
        "--offline", action="store_true",
        help="replay endpoints/findings from the cache — no network activity "
             "(fails if no cached scan matches)",
    )
    scan.add_argument(
        "--no-cache", action="store_true",
        help="don't write scan results to the cache",
    )
    scan.add_argument(
        "--cache-dir", default=None,
        help="override the cache root (default: ~/.ai-vuln-scan/cache)",
    )

    report = sub.add_parser(
        "report", help="generate a report from existing findings.json",
    )
    report.add_argument("findings", help="path to findings.json")
    report.add_argument(
        "--target", default="unknown",
        help="target URL recorded in the report header",
    )
    report.add_argument(
        "--output-dir", default=None,
        help="directory to write report.{md,pdf} into (default: alongside findings.json)",
    )
    report.add_argument(
        "--no-pdf", action="store_true",
        help="skip PDF generation",
    )
    report.add_argument(
        "--no-ai", action="store_true",
        help="disable AI report augmentation",
    )

    crawl = sub.add_parser("crawl", help="crawl endpoints only (writes endpoints.json)")
    crawl.add_argument("url", help="target URL")
    crawl.add_argument(
        "--output-dir", default=None,
        help="where to write endpoints.json (default: ~/.ai-vuln-scan/scan-<timestamp>)",
    )
    crawl.add_argument(
        "--use-ffuf", action="store_true",
        help="also run ffuf content discovery",
    )
    crawl.add_argument(
        "--ask", action="store_true",
        help="prompt to confirm authorization before crawling "
             "(default: auto-confirmed / yes)",
    )
    crawl.add_argument(
        "--wordlist", default=None,
        help="ffuf wordlist path or bundled name (common.txt, api.txt, "
             "seclists/raft-medium-directories.txt); defaults to the "
             "SecLists discovery set (dirs + files + api)",
    )
    crawl.add_argument(
        "--ffuf-delay", type=int, default=None,
        help="ffuf politeness delay in ms between requests (-p)",
    )
    crawl.add_argument(
        "--ffuf-threads", type=int, default=None,
        help="ffuf concurrency/threads (-t)",
    )
    crawl.add_argument(
        "--no-wildcard-filter", action="store_true",
        help="disable SPA/catch-all suppression (see `scan --help`)",
    )
    crawl.add_argument(
        "--scope-allow", action="append", default=[],
        help="additional allowed host (repeatable); subdomains of it match",
    )
    crawl.add_argument(
        "--scope-deny", action="append", default=[],
        help="regex of URLs to skip (repeatable), e.g. 'logout|\\\\.pdf$'",
    )
    crawl.add_argument(
        "--scope-paths", action="append", default=[],
        help="path prefix to allow (repeatable); other paths are skipped",
    )
    crawl.add_argument(
        "--cookie", default=None,
        help="raw Cookie header value for authenticated scans, e.g. "
             "'session=abc123; theme=dark'. Also: AUTH_COOKIE env.",
    )
    crawl.add_argument(
        "--bearer", default=None,
        help="bearer token for authenticated scans -> "
             "'Authorization: Bearer <token>'. Also: AUTH_BEARER env.",
    )
    crawl.add_argument(
        "--auth-header", default=None,
        help="arbitrary request header for authenticated scans, e.g. "
             "'X-Api-Key: 1234'. Also: AUTH_HEADER env.",
    )

    agent = sub.add_parser(
        "agent",
        help="autonomous agentic scan: plan -> probe -> verify -> report loop",
    )
    agent.add_argument("url", help="target URL")
    agent.add_argument(
        "--planner", choices=["auto", "heuristic", "llm"], default="auto",
        help="planning brain: 'llm' uses the configured AI provider, "
             "'heuristic' uses deterministic methodology rules, 'auto' "
             "uses LLM when a provider is configured else heuristic "
             "(default: auto)",
    )
    agent.add_argument(
        "--max-iterations", type=int, default=5,
        help="hard cap on plan->act iterations (default: 5)",
    )
    agent.add_argument(
        "--no-verify", action="store_true",
        help="skip the evidence gate (every finding is replayed before report)",
    )
    agent.add_argument(
        "--output-dir", default=None,
        help="where to write artefacts (default: ~/.ai-vuln-scan/scan-<timestamp>)",
    )
    agent.add_argument(
        "--manual-endpoints", action="append", default=[],
        help="additional routes to probe (repeatable); use for SPA/React API "
             "surfaces invisible to crawling, e.g. /rest/user/login",
    )
    agent.add_argument(
        "--use-ffuf", action="store_true",
        help="also run ffuf content discovery in recon",
    )
    agent.add_argument(
        "--wordlist", default=None,
        help="ffuf wordlist path or bundled name (common.txt, api.txt, "
             "seclists/raft-medium-directories.txt); defaults to the "
             "SecLists discovery set (dirs + files + api)",
    )
    agent.add_argument(
        "--ffuf-delay", type=int, default=None,
        help="ffuf politeness delay in ms between requests (-p)",
    )
    agent.add_argument(
        "--ffuf-threads", type=int, default=None,
        help="ffuf concurrency/threads (-t)",
    )
    agent.add_argument(
        "--max-endpoints", type=int, default=None,
        help="cap on endpoints carried into detection (0 = unlimited)",
    )
    agent.add_argument(
        "--no-wildcard-filter", action="store_true",
        help="disable SPA/catch-all suppression (see `scan --help`)",
    )
    agent.add_argument(
        "--scope-allow", action="append", default=[],
        help="additional allowed host (repeatable); subdomains of it match",
    )
    agent.add_argument(
        "--scope-deny", action="append", default=[],
        help="regex of URLs to skip (repeatable), e.g. 'logout|\\\\.pdf$'",
    )
    agent.add_argument(
        "--scope-paths", action="append", default=[],
        help="path prefix to allow (repeatable); other paths are skipped",
    )
    agent.add_argument(
        "--cookie", default=None,
        help="raw Cookie header value for authenticated scans, e.g. "
             "'session=abc123; theme=dark'. Also: AUTH_COOKIE env.",
    )
    agent.add_argument(
        "--bearer", default=None,
        help="bearer token for authenticated scans -> "
             "'Authorization: Bearer ***'. Also: AUTH_BEARER env.",
    )
    agent.add_argument(
        "--auth-header", default=None,
        help="arbitrary request header for authenticated scans, e.g. "
             "'X-Api-Key: *** Also: AUTH_HEADER env.",
    )
    agent.add_argument(
        "--ask", action="store_true",
        help="prompt to confirm authorization before scanning "
             "(default: auto-confirmed / yes)",
    )
    agent.add_argument(
        "--no-ai", action="store_true",
        help="skip the AI false-positive reducer on findings",
    )
    agent.add_argument(
        "--no-pdf", action="store_true",
        help="skip PDF generation (Markdown report only)",
    )
    agent.add_argument(
        "--no-cache", action="store_true",
        help="do not read/write the scan cache",
    )
    agent.add_argument(
        "--cache-dir", default=None,
        help="override the cache root (default: ~/.ai-vuln-scan/cache)",
    )

    return p


def _configure_logging(settings: Settings, verbose: bool) -> None:
    from src.logging_setup import setup_logging

    setup_logging(settings, verbose=verbose)


def _scope_from_args(target, args) -> "Scope | None":
    """Build a Scope from the CLI's optional allow/deny/paths flags."""
    allow = tuple(getattr(args, "scope_allow", None) or ())
    deny = tuple(getattr(args, "scope_deny", None) or ())
    paths = tuple(getattr(args, "scope_paths", None) or ())
    if not (allow or deny or paths):
        return None
    from src.scope import Scope
    return Scope(target, allowed_hosts=allow, deny_patterns=deny, allowed_paths=paths)


def _wants_confirm(args: argparse.Namespace) -> bool:
    """Authorization gate is opt-in via ``--ask``; default is auto-confirm."""
    return bool(getattr(args, "ask", False))


def _apply_auth_args(settings: Settings, args: argparse.Namespace) -> None:
    """Copy the optional --cookie/--bearer/--auth-header flags onto settings."""
    if getattr(args, "cookie", None):
        settings.auth_cookie = args.cookie
    if getattr(args, "bearer", None):
        settings.auth_bearer = args.bearer
    if getattr(args, "auth_header", None):
        settings.auth_header = args.auth_header


def _run_scan(args: argparse.Namespace) -> int:
    settings = load_settings()
    if getattr(args, "log_level", None):
        settings.log_level = args.log_level
    if getattr(args, "log_file", None):
        settings.log_file = args.log_file
    if getattr(args, "audit_log", None):
        settings.audit_log = args.audit_log
    if getattr(args, "json_logs", False):
        settings.log_json = True
    # Load-control knobs (crash-prevention / politeness).
    if getattr(args, "ffuf_delay", None) is not None:
        settings.ffuf_delay_ms = args.ffuf_delay
    if getattr(args, "ffuf_threads", None) is not None:
        settings.ffuf_threads = args.ffuf_threads
    if getattr(args, "max_endpoints", None) is not None:
        settings.max_detect_endpoints = args.max_endpoints
    if getattr(args, "no_wildcard_filter", False):
        settings.ffuf_wildcard_filter = False
    _apply_auth_args(settings, args)
    _configure_logging(settings, args.verbose)
    target = parse_and_normalize(args.url)

    if _wants_confirm(args) and not confirm_authorization(target):
        print("\n[ABORT] Authorization not confirmed. Exiting.", file=sys.stderr)
        return 1

    print(f"[+] target     : {target}")
    print(f"[+] ai_provider: {settings.ai_provider}")
    print(f"[+] stage      : {args.stage}")

    scope = _scope_from_args(target, args)
    plugins_dir = getattr(args, "plugins_dir", None) or settings.plugins_dir
    if plugins_dir:
        from src.plugins import load_plugins
        results = load_plugins(plugins_dir)
        failed = [r.name for r in results if not r.loaded]
        if failed:
            print(f"[!] {len(failed)} plugin(s) failed: {', '.join(failed)}",
                  file=sys.stderr)
        elif results:
            print(f"[+] plugins: {len(results)} loaded from {plugins_dir}")

    stage = args.stage
    offline = getattr(args, "offline", False)
    use_cache = not getattr(args, "no_cache", False)
    cache_dir = getattr(args, "cache_dir", None)

    if offline:
        print("[+] mode       : OFFLINE (replaying cached scan)")

    try:
        return _run_stage(args, settings, target, scope, offline, use_cache, cache_dir)
    except CacheMissError as exc:
        print(f"[!] cache miss: {exc}", file=sys.stderr)
        print("    Run an online scan first (it populates the cache), "
              "or check --cache-dir/--use-ffuf/--scope-* consistency.",
              file=sys.stderr)
        return 3


def _run_stage(args, settings, target, scope, offline, use_cache, cache_dir) -> int:
    stage = args.stage

    if stage == "full":
        result = run_full_scan(
            target,
            settings=settings,
            output_dir=args.output_dir,
            write_pdf=not args.no_pdf,
            run_analyzer=not args.no_ai,
            use_ffuf=args.use_ffuf,
            manual_endpoints=args.manual_endpoints,
            wordlist=args.wordlist,
            scope=scope,
            offline=offline,
            use_cache=use_cache,
            cache_dir=cache_dir,
        )
        print(f"[+] endpoints  : {result.endpoint_count} -> {result.endpoints_path}")
        print(f"[+] findings   : {result.finding_count} -> {result.findings_path}")
        print(f"[+] report.md  : {result.report_md_path}")
        print(f"[+] report.pdf : {result.report_pdf_path}")
        return 0

    if stage == "crawl":
        endpoints, path = run_crawl_stage(
            target, settings, args.output_dir,
            use_ffuf=args.use_ffuf, wordlist=args.wordlist,
            manual_endpoints=args.manual_endpoints,
            scope=scope, offline=offline, use_cache=use_cache,
            cache_dir=cache_dir,
        )
        print(f"[+] {len(endpoints)} endpoints -> {path}")
        return 0

    if stage == "detect":
        if not args.output_dir and not offline:
            print("[!] --output-dir required for --stage detect", file=sys.stderr)
            return 2
        findings_path, report = run_detect_stage(
            os.path.join(args.output_dir, "endpoints.json"),
            args.output_dir,
            settings=settings,
            offline=offline, use_cache=use_cache, cache_dir=cache_dir,
            target_url=target, use_ffuf=args.use_ffuf, scope=scope,
        )
        n = report.get("endpoint_count", 0)
        print(f"[+] {n} endpoints scanned -> {findings_path}")
        return 0

    # stage == "report"
    if not args.output_dir:
        print("[!] --output-dir required for --stage report", file=sys.stderr)
        return 2
    from src.orchestrator import load_endpoints
    endpoints_path = args.output_dir + "/endpoints.json"
    if not (args.output_dir and __import__("os").path.exists(endpoints_path)):
        # Without endpoints we still can produce a report from findings.
        endpoints = []
    else:
        endpoints = load_endpoints(endpoints_path)
    md_path, pdf_path = run_report_stage(
        args.output_dir + "/findings.json",
        args.output_dir, settings, target_url=target,
        write_pdf=not args.no_pdf,
    )
    print(f"[+] report.md  : {md_path}")
    print(f"[+] report.pdf : {pdf_path}")
    return 0


def _run_report(args: argparse.Namespace) -> int:
    settings = load_settings()
    _configure_logging(settings, args.verbose)
    from pathlib import Path
    findings_path = Path(args.findings).resolve()
    if not findings_path.exists():
        print(f"[!] findings file not found: {findings_path}", file=sys.stderr)
        return 2
    out_dir = Path(args.output_dir) if args.output_dir else findings_path.parent
    provider = None if args.no_ai else None  # factory will resolve from settings
    md_path, pdf_path = run_report_stage(
        str(findings_path), out_dir, settings,
        target_url=args.target, provider=provider, write_pdf=not args.no_pdf,
    )
    print(f"[+] report.md  : {md_path}")
    print(f"[+] report.pdf : {pdf_path}")
    return 0


def _run_crawl(args: argparse.Namespace) -> int:
    settings = load_settings()
    if getattr(args, "ffuf_delay", None) is not None:
        settings.ffuf_delay_ms = args.ffuf_delay
    if getattr(args, "ffuf_threads", None) is not None:
        settings.ffuf_threads = args.ffuf_threads
    if getattr(args, "no_wildcard_filter", False):
        settings.ffuf_wildcard_filter = False
    _apply_auth_args(settings, args)
    _configure_logging(settings, args.verbose)
    target = parse_and_normalize(args.url)
    if _wants_confirm(args) and not confirm_authorization(target):
        print("\n[ABORT] Authorization not confirmed. Exiting.", file=sys.stderr)
        return 1
    endpoints, path = run_crawl_stage(
        target, settings, args.output_dir,
        use_ffuf=args.use_ffuf, wordlist=args.wordlist,
    )
    print(f"[+] {len(endpoints)} endpoints -> {path}")
    return 0


def _run_agent(args: argparse.Namespace) -> int:
    """Run the autonomous agentic scan (planner loop + evidence gate)."""
    from src.agent.loop import run_agentic_scan

    settings = load_settings()
    if getattr(args, "log_level", None):
        settings.log_level = args.log_level
    if getattr(args, "log_file", None):
        settings.log_file = args.log_file
    if getattr(args, "audit_log", None):
        settings.audit_log = args.audit_log
    if getattr(args, "json_logs", False):
        settings.log_json = True
    _apply_auth_args(settings, args)
    _configure_logging(settings, args.verbose)
    target = parse_and_normalize(args.url)

    if _wants_confirm(args) and not confirm_authorization(target):
        print("\n[ABORT] Authorization not confirmed. Exiting.", file=sys.stderr)
        return 1

    print(f"[+] target       : {target}")
    print(f"[+] planner      : {args.planner} (max {args.max_iterations} iterations)")

    # Resolve an AI provider for the LLM planner. ``auto`` degrades to the
    # heuristic planner when no provider is configured; an explicit ``llm``
    # request without one is an error.
    provider = None
    if args.planner in ("auto", "llm"):
        try:
            from src.ai_providers.registry import get_provider

            provider = get_provider(settings)
            if provider is not None:
                print(f"[+] llm          : {provider.name}")
        except Exception as exc:  # noqa: BLE001 - degrade to heuristic
            if args.planner == "llm":
                print(f"[error] LLM planner requested but no usable provider: {exc}",
                      file=sys.stderr)
                return 1
            print(f"[!] no AI provider ({exc}) — falling back to heuristic planner",
                  file=sys.stderr)
            provider = None

    result = run_agentic_scan(
        target,
        settings,
        args.output_dir,
        max_iterations=args.max_iterations,
        planner_name=args.planner,
        provider=provider,
        manual_endpoints=args.manual_endpoints or [],
        use_ffuf=args.use_ffuf,
        wordlist=args.wordlist,
        ffuf_delay=args.ffuf_delay,
        ffuf_threads=args.ffuf_threads,
        max_endpoints=args.max_endpoints or 0,
        use_cache=not args.no_cache,
        cache_dir=args.cache_dir,
        write_pdf=not args.no_pdf,
        run_analyzer=not args.no_ai,
        scope_allow=args.scope_allow,
        scope_deny=args.scope_deny,
        scope_paths=args.scope_paths,
        ask=args.ask,
    )
    print(result.summary())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "report":
            return _run_report(args)
        if args.command == "crawl":
            return _run_crawl(args)
        if args.command == "agent":
            return _run_agent(args)
    except ConfigError as exc:
        print(f"[config] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - top-level safety net
        print(f"[error] {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())