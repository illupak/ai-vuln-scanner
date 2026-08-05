"""Tests for src.cli (Session 1 skeleton)."""
import pytest

import src.cli as cli


def test_help_exits_zero():
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0


def test_version_exits_zero():
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0


def test_no_command_shows_help(capsys):
    assert cli.main([]) == 0
    assert "usage:" in capsys.readouterr().out


def test_scan_aborts_without_authorization(monkeypatch):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: False)
    assert cli.main(["scan", "http://example.com"]) == 1


def test_scan_proceeds_with_authorization(monkeypatch, capsys):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: True)
    assert cli.main(["scan", "http://example.com"]) == 0
    out = capsys.readouterr().out
    assert "http://example.com/" in out
    assert "Crawling is implemented in Session 2" in out


def test_scan_rejects_invalid_url(monkeypatch, capsys):
    monkeypatch.setattr(cli, "confirm_authorization", lambda _url: True)
    assert cli.main(["scan", "ftp://example.com"]) == 1
    assert "Unsupported scheme" in capsys.readouterr().err


def test_report_skeleton(monkeypatch, capsys):
    assert cli.main(["report", "output/findings.json"]) == 0
    assert "Session 5" in capsys.readouterr().out


def test_crawl_skeleton(monkeypatch, capsys):
    assert cli.main(["crawl", "example.com/x"]) == 0
    assert "Session 2" in capsys.readouterr().out