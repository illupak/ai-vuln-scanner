"""Tests for src.url_utils."""
import pytest

from src.url_utils import UrlError, confirm_authorization, parse_and_normalize


# --- parse_and_normalize ---

def test_simple_http_url_normalized():
    assert parse_and_normalize("http://example.com") == "http://example.com/"


def test_adds_scheme_when_missing():
    assert parse_and_normalize("example.com/path") == "https://example.com/path"


def test_preserves_non_default_ports():
    assert parse_and_normalize("http://example.com:8080/x") == "http://example.com:8080/x"


def test_drops_default_ports():
    assert parse_and_normalize("http://example.com:80") == "http://example.com/"
    assert parse_and_normalize("https://example.com:443/x") == "https://example.com/x"


def test_keeps_path_and_cleans():
    assert parse_and_normalize("https://Example.COM/a/b") == "https://example.com/a/b"


def test_rejects_bad_scheme():
    with pytest.raises(UrlError):
        parse_and_normalize("ftp://example.com")


def test_rejects_missing_host():
    with pytest.raises(UrlError):
        parse_and_normalize("http://")


def test_rejects_multicast_ip():
    with pytest.raises(UrlError):
        parse_and_normalize("http://224.0.0.1/")


def test_rejects_empty():
    with pytest.raises(UrlError):
        parse_and_normalize("   ")


# --- confirm_authorization ---

def _make_confirmer(value: str):
    return lambda _prompt: value.strip().lower() in {"y", "yes"}


def test_authorization_yes_true():
    assert confirm_authorization("u", confirm=_make_confirmer("yes")) is True


def test_authorization_y_true():
    assert confirm_authorization("u", confirm=_make_confirmer("y")) is True


def test_authorization_no_false():
    assert confirm_authorization("u", confirm=_make_confirmer("no")) is False


def test_authorization_default_false():
    assert confirm_authorization("u", confirm=_make_confirmer("")) is False


def test_authorization_affirmative_case_insensitive():
    assert confirm_authorization("u", confirm=_make_confirmer("YES")) is True