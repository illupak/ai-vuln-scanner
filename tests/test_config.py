"""Tests for src.config."""
from src.config import ConfigError, load_settings


def test_defaults_without_env():
    s = load_settings({})
    assert s.ai_provider == "openai"
    assert s.http_timeout == 10.0
    assert s.http_verify_tls is True
    assert s.crawl_max_depth == 3
    assert s.request_delay == 0.5
    assert s.ffuf_wordlist == "wordlists/common.txt"


def test_reads_provider_and_keys():
    s = load_settings(
        {
            "AI_PROVIDER": "ollama",
            "OLLAMA_BASE_URL": "http://127.0.0.1:1234",
            "OLLAMA_MODEL": "qwen2",
        }
    )
    assert s.ai_provider == "ollama"
    assert s.ollama_base_url == "http://127.0.0.1:1234"
    assert s.ollama_model == "qwen2"


def test_provider_normalized_to_lowercase():
    s = load_settings({"AI_PROVIDER": "OPENAI"})
    assert s.ai_provider == "openai"


def test_bool_parsing():
    s = load_settings({"HTTP_VERIFY_TLS": "0"})
    assert s.http_verify_tls is False
    s = load_settings({"HTTP_VERIFY_TLS": "false"})
    assert s.http_verify_tls is False


def test_invalid_provider_raises():
    try:
        load_settings({"AI_PROVIDER": "bogus"})
    except ConfigError as e:
        assert "AI_PROVIDER" in str(e)
    else:
        raise AssertionError("expected ConfigError")


def test_invalid_float_raises():
    try:
        load_settings({"HTTP_TIMEOUT": "abc"})
    except ConfigError as e:
        assert "HTTP_TIMEOUT" in str(e)
    else:
        raise AssertionError("expected ConfigError")