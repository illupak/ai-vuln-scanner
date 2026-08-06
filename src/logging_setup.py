"""Structured logging, file logging, and an audit trail (T6.7).

Responsibilities
----------------
* :func:`setup_logging` configures the Python root logger once per run:
  console + optional file handler, at :attr:`~src.config.Settings.log_level`
  (``LOG_LEVEL``). When ``log_json`` is enabled, records are written as
  single-line JSON (structured) for machine parsing / log aggregation.
* :func:`audit` appends immutable, structured JSON-lines to an audit trail
  file (``AUDIT_LOG``, default ``~/.ai-vuln-scan/audit.jsonl``). Audit events
  always use JSON regardless of :attr:`~src.config.Settings.log_json`, so the
  trail is stably parseable and never coloured by the human log sink.

The audit file is append-only and unrelated to the rotating application log,
so an authoritative history of key scan actions survives log rotation.
"""
from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import Settings

# Default locations when the matching setting is left empty.
DEFAULT_SCAN_DIR = Path.home() / ".ai-vuln-scan"
DEFAULT_LOG_FILE = DEFAULT_SCAN_DIR / "scanner.log"
DEFAULT_AUDIT_FILE = DEFAULT_SCAN_DIR / "audit.jsonl"

_LOCK = threading.Lock()

# Resolved (absolute) audit path for :func:`audit`. Set by setup_logging.
_audit_path: Path | None = None


def default_paths(settings: Settings) -> dict[str, Path]:
    """Resolve effective log/audit paths from a Settings object."""
    return {
        "log": (Path(settings.log_file).expanduser()
                if settings.log_file else DEFAULT_LOG_FILE),
        "audit": (Path(settings.audit_log).expanduser()
                  if settings.audit_log else DEFAULT_AUDIT_FILE),
    }


def _level(name: str) -> int:
    return getattr(logging, name.upper(), logging.INFO)


class StructuredFormatter(logging.Formatter):
    """Emit a one-line JSON object per record.

    Fields: ``ts``, ``level``, ``logger``, ``msg``, plus any ``extra``
    merged in from ``record.audit`` (a dict), which lets callers attach
    structured context (e.g. ``{"endpoint_count": 3}``).
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc)
                          .isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "audit", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, ensure_ascii=False, default=str, sort_keys=True)


def _plain_formatter() -> logging.Formatter:
    return logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")


def setup_logging(
    settings: Settings,
    *,
    verbose: bool = False,
    log_file: str | Path | None = None,
    audit_log: str | Path | None = None,
    console: bool = True,
    file: bool = True,
) -> dict[str, Path]:
    """Configure the root logger + file handler, and wire the audit sink.

    ``log_file``/``audit_log`` override ``settings.log_file``/``audit_log``
    (and their defaults), useful for testing. Returns the resolved paths.
    """
    paths = default_paths(settings)
    if log_file is not None:
        paths["log"] = Path(log_file).expanduser()
    if audit_log is not None:
        paths["audit"] = Path(audit_log).expanduser()

    level = _level("DEBUG" if verbose else settings.log_level)
    fmt = StructuredFormatter() if settings.log_json else _plain_formatter()

    root = logging.getLogger()
    root.setLevel(level)
    # Remove any pre-configured handlers so re-entry (tests, repeated calls)
    # behaves deterministically.
    for h in list(root.handlers):
        root.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass

    if console:
        ch = logging.StreamHandler(sys.stderr)
        ch.setFormatter(fmt)
        root.addHandler(ch)

    if log_file is not None or settings.log_file:
        paths["log"].parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(paths["log"], encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)

    with _LOCK:
        globals()["_audit_path"] = paths["audit"]
    paths["audit"].parent.mkdir(parents=True, exist_ok=True)
    # Reset the cached writer so it resolves the new audit path.
    globals()["_writer"] = None
    return paths


class _AuditWriter:
    """Append-only JSON-lines audit sink."""

    def __init__(self, path: Path):
        self.path = path

    def write(self, event: str, **fields: Any) -> None:
        record = {
            "event": event,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        }
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False, default=str, sort_keys=True)
        with _LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


_writer: _AuditWriter | None = None


def _get_writer() -> _AuditWriter | None:
    """Bound audit writer for the current ``_audit_path``.

    Returns None when :func:`setup_logging` hasn't been called yet, so the
    audit trail is only written by runs that opted into logging setup.
    """
    global _writer
    if _audit_path is None:
        return None
    if _writer is None or _writer.path != _audit_path:
        _writer = _AuditWriter(_audit_path)
    return _writer


def audit(event: str, **fields: Any) -> None:
    """Write one JSON-lines audit event. Best effort; never raises.

    No-op until :func:`setup_logging` has been called (the CLI does this
    before every command), so library callers that never configure logging
    don't silently write audit files.
    """
    writer = _get_writer()
    if writer is None:
        return
    try:
        writer.write(event, **fields)
    except OSError:  # pragma: no cover - audit must never break the scan
        pass


def reset_logging() -> None:
    """Forget the configured audit path (used by tests between runs)."""
    global _writer, _audit_path
    with _LOCK:
        _audit_path = None
        _writer = None