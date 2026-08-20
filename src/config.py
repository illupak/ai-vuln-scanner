"""Configuration loading and validation.

Loads settings from environment variables and a .env file (via python-dotenv).
Exposes a typed Settings object. Any locally-run process first tries to load
.env from the project root.

Provider is one of: openai | anthropic | deepseek | ollama | none (degraded mode).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Try to load .env from project root (best-effort; OK if missing)
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

VALID_PROVIDERS = {"openai", "anthropic", "deepseek", "ollama", "none"}


class ConfigError(Exception):
    """Raised when configuration is invalid or missing required values."""


@dataclass
class Settings:
    """Typed application settings."""

    # AI
    ai_provider: str = "openai"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-5"
    anthropic_base_url: str = "https://api.anthropic.com"
    deepseek_api_key: str = ""
    deepseek_model: str = "deepseek-chat"
    deepseek_base_url: str = "https://api.deepseek.com"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"

    # Scanning
    http_timeout: float = 10.0
    http_verify_tls: bool = True
    crawl_max_depth: int = 3
    request_delay: float = 0.5

    # Stealth
    stealth_user_agents: bool = True   # rotate browser-like UAs per request
    http_proxy: str = ""               # e.g. "http://127.0.0.1:8080"

    # Plugins
    plugins_dir: str = ""              # dir of *.py detector/provider plugins

    # Logging
    log_level: str = "INFO"           # DEBUG|INFO|WARNING|ERROR|CRITICAL
    log_file: str = ""                # path; "" -> ~/.ai-vuln-scan/scanner.log
    audit_log: str = ""               # JSON-lines audit trail; "" -> default
    log_json: bool = False            # emit JSON-lines (structured) instead of text

    # ffuf
    ffuf_wordlist: str = "wordlists/common.txt"
    # ffuf politeness / load knobs. The discovery lists are huge (10k-30k
    # entries); without a delay + bounded threads they can overload and crash
    # the target server. Raise FFUF_DELAY_MS for very fragile targets.
    ffuf_delay_ms: int = 0          # per-request sleep for ffuf (-p)
    ffuf_threads: int = 10          # ffuf concurrency (-t)
    # Cap on how many discovered endpoints the detection stage will actually
    # probe. 0 = unlimited. Use MAX_DETECT_ENDPOINTS / --max-endpoints to bound
    # load against targets that cannot sustain scanning a huge surface.
    max_detect_endpoints: int = 0
    # Suppress SPA/catch-all false positives: probe the fuzz position with a
    # random string and drop ffuf hits sharing that (status, size) signature.
    # Disable with FFUF_WILDCARD_FILTER=0 / --no-wildcard-filter when the
    # target legitimately serves distinct pages at every path.
    ffuf_wildcard_filter: bool = True
    # Discovery set: multiple wordlists run in sequence during ffuf discovery.
    # Defaults to bundled SecLists lists (directories + files + API endpoints).
    ffuf_wordlists: list[str] = field(default_factory=lambda: [
        "seclists/raft-medium-directories.txt",
        "seclists/raft-medium-files.txt",
        "seclists/common-api-endpoints-mazen160.txt",
    ])
    ffuf_path: str = "ffuf"

    # Time-based blind SQLi: minimum seconds the injected sleep probe must
    # take ABOVE a non-sleeping control injection on the same parameter
    # before the parameter is flagged. Raise it for very noisy networks,
    # lower it for fast local targets. Env: SQLI_TIME_THRESHOLD.
    sqli_time_threshold: float = 2.0

    # Authenticated scanning (all optional). Credentials are injected into
    # EVERY request path (crawl, detection probes, ffuf discovery) so
    # post-auth routes (BAC / IDOR / data exposure) become visible.
    # Prefer env vars over CLI flags so tokens never appear in shell
    # history: AUTH_COOKIE / AUTH_BEARER / AUTH_HEADER.
    auth_cookie: str = ""      # raw Cookie header value, e.g. "session=abc; theme=dark"
    auth_bearer: str = ""      # bearer token -> "Authorization: Bearer <token>"
    auth_header: str = ""      # arbitrary "Name: value" request header, e.g. "X-Api-Key: 1234"

    _VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}

    def __post_init__(self) -> None:
        if self.ai_provider not in VALID_PROVIDERS:
            raise ConfigError(
                f"Invalid AI_PROVIDER '{self.ai_provider}'. "
                f"Choose one of: {', '.join(sorted(VALID_PROVIDERS))}"
            )
        level = self.log_level.upper()
        if level not in self._VALID_LOG_LEVELS:
            raise ConfigError(
                f"Invalid LOG_LEVEL '{self.log_level}'. "
                f"Choose one of: {', '.join(sorted(self._VALID_LOG_LEVELS))}"
            )
        self.log_level = level


def _get(env: dict[str, str], key: str, default: str) -> str:
    return env.get(key, default).strip()


def load_settings(env: dict[str, str] | None = None) -> Settings:
    """Build Settings from an env mapping (default: os.environ)."""
    e: dict[str, str] = env if env is not None else dict(os.environ)

    def b(name: str, default: bool) -> bool:
        val = e.get(name)
        if val is None:
            return default
        return val.strip().lower() in {"1", "true", "yes", "on"}

    def f(name: str, default: float) -> float:
        val = e.get(name)
        if val is None:
            return default
        try:
            return float(val)
        except ValueError as exc:
            raise ConfigError(f"{name} must be a number, got '{val}'") from exc

    settings = Settings(
        ai_provider=_get(e, "AI_PROVIDER", "openai").lower(),
        openai_api_key=_get(e, "OPENAI_API_KEY", ""),
        openai_model=_get(e, "OPENAI_MODEL", "gpt-4o-mini"),
        openai_base_url=_get(e, "OPENAI_BASE_URL", "https://api.openai.com/v1"),
        anthropic_api_key=_get(e, "ANTHROPIC_API_KEY", ""),
        anthropic_model=_get(e, "ANTHROPIC_MODEL", "claude-sonnet-4-5"),
        anthropic_base_url=_get(e, "ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
        deepseek_api_key=_get(e, "DEEPSEEK_API_KEY", ""),
        deepseek_model=_get(e, "DEEPSEEK_MODEL", "deepseek-chat"),
        deepseek_base_url=_get(e, "DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
        ollama_base_url=_get(e, "OLLAMA_BASE_URL", "http://localhost:11434"),
        ollama_model=_get(e, "OLLAMA_MODEL", "llama3.2"),
        http_timeout=f("HTTP_TIMEOUT", 10.0),
        http_verify_tls=b("HTTP_VERIFY_TLS", True),
        crawl_max_depth=int(_get(e, "CRAWL_MAX_DEPTH", "3")),
        request_delay=f("REQUEST_DELAY", 0.5),
        stealth_user_agents=b("STEALTH_USER_AGENTS", True),
        http_proxy=_get(e, "HTTP_PROXY", ""),
        plugins_dir=_get(e, "PLUGINS_DIR", ""),
        log_level=_get(e, "LOG_LEVEL", "INFO"),
        log_file=_get(e, "LOG_FILE", ""),
        audit_log=_get(e, "AUDIT_LOG", ""),
        log_json=b("LOG_JSON", False),
        ffuf_wordlist=_get(e, "FFUF_WORDLIST", "wordlists/common.txt"),
        ffuf_path=_get(e, "FFUF_PATH", "ffuf"),
        ffuf_delay_ms=int(_get(e, "FFUF_DELAY_MS", "0")),
        ffuf_threads=int(_get(e, "FFUF_THREADS", "10")),
        max_detect_endpoints=int(_get(e, "MAX_DETECT_ENDPOINTS", "0")),
        ffuf_wildcard_filter=b("FFUF_WILDCARD_FILTER", True),
        sqli_time_threshold=f("SQLI_TIME_THRESHOLD", 2.0),
        auth_cookie=_get(e, "AUTH_COOKIE", ""),
        auth_bearer=_get(e, "AUTH_BEARER", ""),
        auth_header=_get(e, "AUTH_HEADER", ""),
    )
    # FFUF_WORDLISTS (comma-separated) overrides the bundled discovery set.
    raw_wls = e.get("FFUF_WORDLISTS")
    if raw_wls is not None and raw_wls.strip():
        settings.ffuf_wordlists = [
            n.strip() for n in raw_wls.split(",") if n.strip()
        ]
    return settings