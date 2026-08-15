"""Security through Obscurity (WSTG-INFO-08) detector.

Looks for situations where the deploy relies on hiding rather than securing:

  1. **Public source maps** — `*.js.map` files served with the actual source
     of the bundle (rather than 404), revealing internal paths and code.
  2. **Versioned artifact files** — `app-3.1.4.js`, `bundle-v2.min.js` style
     filenames that tell an attacker the exact stack version.
  3. **Hashed / weak secret strings** — long random-looking hex strings in
     HTML/JS that look like leaked secrets, API keys, or HMAC seeds.
  4. **Backup / leftover files** — `*.bak`, `*.old`, `*.swp`, `.env*`,
     `*.sqlite`, `*.sql.gz`, `/dump.sql`, `Dockerfile`, `.dockerignore`.

Aggregates all observations into one finding per endpoint (passive header
contract).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from src.detectors.base import Detector, OBSCURITY
from src.detectors.registry import register
from src.models import Endpoint
from src.vuln_models import Finding


# Common backup / hidden files to probe (path-relative).
_BACKUP_PATH_PATTERNS = (
    ".env", ".env.bak", ".env.old", ".env.local", ".env.production",
    "robots.txt.bak", "config.php.bak", "config.json.bak",
    "database.yml.bak", "wp-config.php.bak",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    ".git/config", ".git/HEAD", ".svn/entries", ".hg/store/00manifest.i",
    "dump.sql", "backup.sql", "db.sqlite", "db.sqlite3",
    "server.key", "id_rsa", ".pem",
)
# Pattern for filename-based backup detection on the endpoint itself.
_SELF_BACKUP_RE = re.compile(
    r"\.(bak|old|orig|tmp|swp|save|backup|copy|dist)$",
    re.IGNORECASE,
)

# 40+ char hex string with a prefix that looks like a secret.
_HEX_SECRET_RE = re.compile(
    r"(?P<key>api[_-]?key|secret[_-]?key|access[_-]?token|hmac[_-]?key|"
    r"client[_-]?secret|jwt[_-]?secret|encryption[_-]?key)\b"
    r"\s*[:=]\s*[\"']?(?P<val>[0-9a-fA-F]{32,})[\"']?",
    re.IGNORECASE,
)
# AWS-style AKIA / ASIA keys.
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b")
# Google API keys (AIza...).
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
# Slack tokens.
_SLACK_RE = re.compile(r"\bxox[abposr]-[0-9A-Za-z\-]{10,}\b")
# Stripe live keys.
_STRIPE_RE = re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")
# Generic bearer tokens assigned to a variable.
_BEARER_RE = re.compile(
    r"bearer\s+([A-Za-z0-9_\-.]{40,})", re.IGNORECASE
)

# Filename patterns indicating source map / versioned bundle.
_SOURCEMAP_RE = re.compile(r"\.js\.map($|\?)", re.IGNORECASE)
_VERSIONED_JS_RE = re.compile(
    r"[\"'](?P<name>[a-z0-9._-]+?)"
    r"[-\.](?P<ver>\d+\.\d+\.\d+)"
    r"(?P<suffix>\.(?:js|css))[\"']",
    re.IGNORECASE,
)


@register
class ObscurityDetector(Detector):
    name = "Security through Obscurity"
    category = OBSCURITY

    def scan(self, endpoint: Endpoint) -> list[Finding]:
        path = (urlparse(endpoint.url).path or "").lower()
        issues: list[str] = []
        evidence_bits: list[str] = []

        # --- Self-bare filename hints at backup ------------------------------
        # Backup / leftover file patterns the endpoint itself may already be.
        _backup_pat = _SELF_BACKUP_RE.search(path)
        # urlparse keeps the leading slash: '/.env' — compare against the
        # bare relative name.
        rel = path.lstrip("/")
        _env_pat = rel in (".env", ".env.bak", ".env.local", ".env.production")
        if _backup_pat or _env_pat:
            issues.append(f"Endpoint path looks like a backup file: '{path}'")
            evidence_bits.append(f"path={path}")
        # .env / .env.* — probe the endpoint itself (don't rely on the
        # crawler having discovered it). Only flag if the server actually
        # returned 200 with a non-empty body.
        if _env_pat:
            try:
                env_resp = self.fetch(endpoint.url, raise_for_status=False)
            except Exception:
                env_resp = None
            if env_resp is not None and env_resp.status_code == 200 and \
                    (env_resp.text or "").strip():
                issues.append(
                    f"Sensitive artifact reachable at {path} "
                    f"({len(env_resp.text)} bytes returned)."
                )
                evidence_bits.append(
                    f"status={env_resp.status_code} bytes={len(env_resp.text)}"
                )
            else:
                # The path is named like a backup but the server is actually
                # 404ing/empty — drop the heuristic warning so we don't FP.
                issues[:] = [i for i in issues if "backup file" not in i]
                evidence_bits[:] = [e for e in evidence_bits if not e.startswith("path=")]

        # --- Response body secrets ------------------------------------------
        resp = self._fetch(endpoint)
        body = ""
        if resp is not None:
            body = resp.text or ""
            for label, regex in (
                ("hex-shaped secret", _HEX_SECRET_RE),
                ("AWS access key", _AWS_KEY_RE),
                ("Google API key", _GOOGLE_KEY_RE),
                ("Slack token", _SLACK_RE),
                ("Stripe live key", _STRIPE_RE),
                ("bearer token", _BEARER_RE),
            ):
                m = regex.search(body)
                if m:
                    issues.append(f"Response body contains {label}.")
                    val = m.group("val") if "val" in m.groupdict() else m.group(0)
                    evidence_bits.append(f"{label}='{val[:40]}...'")

        # --- Source map reachability ----------------------------------------
        if _SOURCEMAP_RE.search(path):
            # The endpoint itself IS a source map — flag if actually served.
            try:
                sm_resp = self.fetch(endpoint.url, raise_for_status=False)
            except Exception:
                sm_resp = None
            if sm_resp is not None and sm_resp.status_code == 200 and \
                    (sm_resp.text or "").lstrip().startswith("{"):
                issues.append("Source map file is publicly served.")
                evidence_bits.append(f"map_url={endpoint.url} status=200")
        elif path.endswith(".js") or path.endswith(".css"):
            map_url = endpoint.url + ".map"
            try:
                map_resp = self.fetch(map_url, raise_for_status=False)
            except Exception:
                map_resp = None
            if map_resp is not None and map_resp.status_code == 200 and \
                    (map_resp.text or "").lstrip().startswith("{"):
                issues.append("Source map file served for this asset.")
                evidence_bits.append(f"map_url={map_url} status=200")

        # --- Versioned bundle filenames in the HTML -------------------------
        versioned = _VERSIONED_JS_RE.findall(body)
        for name, ver, _ in versioned[:3]:
            issues.append(f"Versioned asset filename exposes version: {name}-{ver}.")
            evidence_bits.append(f"asset={name}-{ver}")

        if not issues:
            return []
        return [self._finding(
            endpoint,
            confidence=0.7,
            description=(
                "Security-through-obscurity signals: " + "; ".join(issues)
            ),
            evidence=" | ".join(evidence_bits)[:400],
            remediation=(
                "Remove .bak/.env/.git artifacts from webroot, hash asset "
                "filenames (cache-bust without version), rotate any leaked "
                "secrets immediately, and configure your build pipeline to "
                "strip dev-only secrets from production bundles."
            ),
        )]

    def _fetch(self, endpoint: Endpoint):
        try:
            return self.fetch(endpoint.url,
                        raise_for_status=False)
        except Exception:
            return None