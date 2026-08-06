"""Tests for src.ffuf_runner (wordlist resolution)."""
from pathlib import Path

import pytest

from src.ffuf_runner import BUNDLED_WORDLISTS_DIR, FfufError, resolve_wordlist


def test_resolves_bare_bundled_name():
    assert resolve_wordlist("common.txt") == BUNDLED_WORDLISTS_DIR / "common.txt"


def test_resolves_explicit_absolute_path(tmp_path):
    wl = tmp_path / "mine.txt"
    wl.write_text("admin\n")
    assert resolve_wordlist(wl) == wl


def test_resolves_relative_path(tmp_path, monkeypatch):
    wl = tmp_path / "mine.txt"
    wl.write_text("admin\n")
    monkeypatch.chdir(tmp_path)
    assert resolve_wordlist("mine.txt") == wl


def test_falls_back_to_default():
    assert resolve_wordlist(None, default="api.txt") == BUNDLED_WORDLISTS_DIR / "api.txt"


def test_falls_back_to_bundled_common_when_nothing_given():
    assert resolve_wordlist(None) == BUNDLED_WORDLISTS_DIR / "common.txt"


def test_raises_when_everything_missing(tmp_path):
    with pytest.raises(FfufError, match="no wordlist found"):
        resolve_wordlist("nope.txt", default="also-nope.txt", bundled_dir=tmp_path)


def test_bundled_lists_are_nonempty():
    for name in ("common.txt", "api.txt"):
        p = BUNDLED_WORDLISTS_DIR / name
        assert p.is_file(), f"bundled {name} missing"
        lines = [ln for ln in p.read_text().splitlines() if ln.strip()]
        assert len(lines) > 50, f"{name} too small ({len(lines)} entries)"
