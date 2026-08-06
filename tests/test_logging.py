"""Tests for structured logging, file logging, and audit trail (T6.7)."""
import json
import logging

import pytest

from src.config import ConfigError, Settings, load_settings
from src.logging_setup import (
    StructuredFormatter,
    audit,
    reset_logging,
    setup_logging,
)


@pytest.fixture(autouse=True)
def _reset_logging():
    yield
    reset_logging()


# ---------------------------------------------------------------------------
# Settings wiring
# ---------------------------------------------------------------------------


def test_log_level_env_wired():
    s = load_settings({"LOG_LEVEL": "warning"})
    assert s.log_level == "WARNING"


def test_log_file_and_audit_env_wired():
    s = load_settings({"LOG_FILE": "/tmp/x.log", "AUDIT_LOG": "/tmp/a.jsonl"})
    assert s.log_file == "/tmp/x.log"
    assert s.audit_log == "/tmp/a.jsonl"


def test_log_json_env():
    assert load_settings({"LOG_JSON": "1"}).log_json is True
    assert load_settings({}).log_json is False


def test_invalid_log_level_rejected():
    with pytest.raises(ConfigError):
        Settings(log_level="chatty")


def test_log_level_normalised_to_upper():
    s = load_settings({"LOG_LEVEL": "debug"})
    assert s.log_level == "DEBUG"


# ---------------------------------------------------------------------------
# setup_logging + formatter
# ---------------------------------------------------------------------------


def test_setup_logging_writes_log_file(tmp_path):
    setup_logging(Settings(ai_provider="none"), log_file=tmp_path / "app.log")
    logging.getLogger("src.test").info("hello world")
    _flush_handlers()
    assert "hello world" in (tmp_path / "app.log").read_text()


def _flush_handlers():
    for h in logging.getLogger().handlers:
        h.flush()


def test_json_logs_emit_structured_lines(tmp_path):
    setup_logging(
        Settings(ai_provider="none", log_json=True),
        log_file=tmp_path / "app.log",
    )
    logging.getLogger("src.test").info(
        "scan started", extra={"audit": {"targets": "http://x/", "count": 3}}
    )
    _flush_handlers()
    lines = (tmp_path / "app.log").read_text().strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["msg"] == "scan started"
    assert record["targets"] == "http://x/"
    assert record["count"] == 3
    assert {"level", "logger", "ts"} <= set(record)


def test_structured_formatter_merges_extra():
    record = logging.LogRecord(
        name="m", level=logging.INFO, pathname=__file__, lineno=1,
        msg="boom", args=(), exc_info=None,
    )
    record.audit = {"count": 3}
    out = json.loads(StructuredFormatter().format(record))
    assert out["msg"] == "boom"
    assert out["count"] == 3


def test_verbose_enables_debug():
    from src.logging_setup import _level
    assert _level("DEBUG") == logging.DEBUG
    assert _level("INFO") == logging.INFO
    assert _level("info") == logging.INFO


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def test_audit_is_noop_before_setup(tmp_path):
    reset_logging()
    audit("scan", target="http://x/")  # must not raise and must not write anywhere
    assert not (tmp_path / "audit.jsonl").exists()


def test_audit_writes_json_lines(tmp_path):
    setup_logging(Settings(ai_provider="none"),
                  audit_log=tmp_path / "audit.jsonl")
    audit("scan.start", target="http://target.test/", offline=False)
    audit("scan.complete", finding_count=2)
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
    ev1 = json.loads(lines[0])
    assert ev1["event"] == "scan.start"
    assert ev1["target"] == "http://target.test/"
    assert "ts" in ev1
    ev2 = json.loads(lines[1])
    assert ev2["event"] == "scan.complete"
    assert ev2["finding_count"] == 2


def test_audit_errors_do_not_raise(tmp_path, monkeypatch):
    setup_logging(Settings(ai_provider="none"),
                  audit_log=tmp_path / "audit.jsonl")
    from src import logging_setup

    monkeypatch.setattr(
        logging_setup._AuditWriter, "write",
        lambda self, event, **kwargs: (_ for _ in ()).throw(OSError("disk full")),
    )
    audit("boom", target="http://x/")  # must swallow OSError


def test_setup_logging_resets_previous_audit_path(tmp_path):
    reset_logging()
    first = tmp_path / "one" / "a.jsonl"
    second = tmp_path / "two" / "a.jsonl"
    setup_logging(Settings(ai_provider="none"), audit_log=first)
    audit("first", n=1)
    setup_logging(Settings(ai_provider="none"), audit_log=second)
    audit("second", n=2)
    assert "first" in first.read_text()
    assert "second" in second.read_text()
    assert "first" not in second.read_text()