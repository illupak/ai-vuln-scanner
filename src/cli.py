"""Command-line entry point for the AI vuln scanner.

Session 1 scope: proves the pipeline config -> URL validation -> authorization
gate -> handoff. Crawl/detect/report subcommands are stubbed and filled in
during later sessions.
"""
from __future__ import annotations

import argparse
import sys

from src.config import ConfigError, load_settings
from src.url_utils import confirm_authorization, parse_and_normalize

__version__ = "0.1.0"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai-vuln-scan",
        description="AI-Powered Web Application Vulnerability Scanner & Pentesting Assistant.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=False)

    scan = sub.add_parser("scan", help="crawl + detect + analyze (full or staged)")
    scan.add_argument("url", help="target URL (e.g. http://localhost:8080)")
    scan.add_argument(
        "--stage",
        choices=["crawl", "detect", "report", "full"],
        default="full",
        help="which stage(s) to run (default: full)",
    )

    report = sub.add_parser("report", help="generate a report from existing findings")
    report.add_argument("findings", help="path to findings.json")

    crawl = sub.add_parser("crawl", help="crawl endpoints only (returns crawl json)")
    crawl.add_argument("url", help="target URL")

    return p


def _run_scan(url: str, stage: str) -> int:
    settings = load_settings()
    target = parse_and_normalize(url)

    if not confirm_authorization(target):
        print("\n[ABORT] Authorization not confirmed. Exiting.", file=sys.stderr)
        return 1

    print(f"\n[+] target     : {target}")
    print(f"[+] ai_provider: {settings.ai_provider}")
    print(f"[+] stage     : {stage}")

    if stage in {"full", "crawl"}:
        msg = "Crawling is implemented in Session 2 (Task 2.1-2.4)."
    elif stage == "detect":
        msg = "Detection engines land in Session 3 (Task 3.1-3.6)."
    else:  # report
        msg = "Reporting lands in Session 5 (Tasks 5.1-5.5)."
    print(f"[!] {msg} Nothing to run yet.")
    return 0


def _run_report(path: str) -> int:
    print(f"[report] (skeleton) findings file: {path}. Real report lands in Session 5.")
    return 0


def _run_crawl(url: str) -> int:
    target = parse_and_normalize(url)
    print(f"[crawl] (skeleton) normalized target: {target}. ffuf/BS4 crawl lands in Session 2.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return _run_scan(args.url, args.stage)
        if args.command == "report":
            return _run_report(args.findings)
        if args.command == "crawl":
            return _run_crawl(args.url)
    except ConfigError as exc:
        print(f"[config] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - top-level safety net
        print(f"[error] {exc}", file=sys.stderr)
        return 1

    # no command -> show help
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())