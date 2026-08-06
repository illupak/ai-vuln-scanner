"""Tests for src.scope (scope enforcement)."""
import pytest

from src.scope import Scope, _origin_of, _path_matches


# ---------------------------------------------------------------------------
# Basic host scope
# ---------------------------------------------------------------------------


def test_target_origin_always_allowed():
    s = Scope("https://example.com/app")
    assert s.allowed("https://example.com/")
    assert s.allowed("https://example.com/app/page")
    assert s.allowed("https://example.com:443/x")


def test_foreign_host_rejected():
    s = Scope("https://example.com/app")
    assert not s.allowed("https://evil.com/")
    assert not s.allowed("http://example.com.evil.com/")


def test_scheme_restricted():
    s = Scope("https://example.com/")
    assert not s.allowed("ftp://example.com/")
    assert not s.allowed("file:///etc/passwd")


def test_missing_scheme_or_host_rejected():
    s = Scope("https://example.com/")
    assert not s.allowed("javascript:alert(1)")
    assert not s.allowed("//no-scheme.com/")
    assert not s.allowed("")


def test_subdomain_requires_allowed_hosts():
    # Subdomains are NOT allowed unless explicitly listed.
    s = Scope("https://example.com/")
    assert not s.allowed("https://sub.example.com/")
    s2 = Scope("https://example.com/", allowed_hosts=("example.com",))
    assert s2.allowed("https://sub.example.com/")
    assert s2.allowed("https://deep.sub.example.com/")


# ---------------------------------------------------------------------------
# Path prefixes
# ---------------------------------------------------------------------------


def test_path_prefix_whitelist():
    s = Scope("https://example.com/", allowed_paths=("/app", "/api"))
    assert s.allowed("https://example.com/app")
    assert s.allowed("https://example.com/app/users/1")
    assert s.allowed("https://example.com/api/v2/x")
    assert not s.allowed("https://example.com/other")
    assert not s.allowed("https://example.com/appx")  # not a real prefix


def test_path_matches_exact_and_prefix():
    assert _path_matches("/app", ("/app",))
    assert _path_matches("/app/users", ("/app",))
    assert not _path_matches("/appx", ("/app",))
    assert _path_matches("/appx", ("/appx",))


# ---------------------------------------------------------------------------
# Deny patterns
# ---------------------------------------------------------------------------


def test_deny_regex_blocks_urls():
    s = Scope("https://example.com/", deny_patterns=(r"logout", r"\.pdf$"))
    assert not s.allowed("https://example.com/logout")
    assert not s.allowed("https://example.com/file.pdf")
    assert s.allowed("https://example.com/login")


def test_deny_applies_even_on_target_origin():
    s = Scope("https://example.com/", deny_patterns=(r"admin",))
    assert not s.allowed("https://example.com/admin")
    assert s.allowed("https://example.com/home")


# ---------------------------------------------------------------------------
# filter() / explain()
# ---------------------------------------------------------------------------


def test_filter_keeps_only_allowed():
    s = Scope("https://example.com/")
    urls = [
        "https://example.com/a",
        "https://evil.com/b",
        "https://example.com/c",
    ]
    assert s.filter(urls) == ["https://example.com/a", "https://example.com/c"]


def test_explain_reasons():
    s = Scope("https://example.com/", deny_patterns=(r"admin",))
    assert s.explain("https://example.com/") == "allowed"
    assert "scheme" in s.explain("ftp://example.com/")
    assert "host" in s.explain("https://evil.com/")
    assert "deny" in s.explain("https://example.com/admin")


def test_explain_missing_parts():
    s = Scope("https://example.com/")
    assert "scheme" in s.explain("javascript:alert(1)")
    assert "host" in s.explain("https:///nohost")


# ---------------------------------------------------------------------------
# origin helper
# ---------------------------------------------------------------------------


def test_origin_of_strips_path_and_query():
    assert _origin_of("https://example.com/app?q=1#x") == "https://example.com"
    assert _origin_of("http://example.com:8080/x") == "http://example.com:8080"


def test_origin_of_normalizes_scheme_case():
    assert _origin_of("HTTPS://Example.COM/") == "https://example.com"


def test_scope_with_port_target():
    s = Scope("http://localhost:8000/app")
    assert s.allowed("http://localhost:8000/app/page")
    assert not s.allowed("http://localhost:8001/app/page")


def test_scope_accepts_settings_style_lists():
    s = Scope(
        "https://example.com/",
        allowed_hosts=("cdn.example.com",),
        allowed_paths=("/assets",),
    )
    assert s.allowed("https://cdn.example.com/assets/img.png")
    assert not s.allowed("https://cdn.example.com/api/data")
