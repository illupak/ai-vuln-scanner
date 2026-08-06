"""Scan cache + offline replay.

After every crawl + detect cycle the pipeline writes a cache entry keyed by
the scan inputs (target URL, ffuf flag, scope). A later run with
``offline=True`` replays that entry — endpoints and findings — without
touching the network. Useful for re-running reports, sharing findings, or
analysing a target that is no longer reachable.

Layout under the cache root (default ``~/.ai-vuln-scan/cache``)::

    <key>/endpoints.json
    <key>/findings.json
    <key>/meta.json

``<key>`` is a truncated SHA-256 hex digest of the scan inputs.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from src.vuln_models import Finding

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1


class CacheMissError(KeyError):
    """Raised when an offline run cannot find a usable cache entry."""


@dataclass(frozen=True)
class ScanKey:
    """Deterministic identity of a scan run, used as the cache lookup key."""

    target_url: str
    use_ffuf: bool = False
    scope_allow: tuple[str, ...] = ()
    scope_deny: tuple[str, ...] = ()

    def digest(self) -> str:
        material = "|".join([
            self.target_url.strip().rstrip("/"),
            "ffuf" if self.use_ffuf else "crawl",
            ",".join(sorted(self.scope_allow)),
            ",".join(sorted(self.scope_deny)),
        ])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


class ScanCache:
    """Filesystem store of scan results, keyed by :class:`ScanKey`."""

    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root else (
            Path.home() / ".ai-vuln-scan" / "cache"
        )

    # ------------------------------------------------------------- paths
    def _dir(self, key: ScanKey) -> Path:
        return self.root / key.digest()

    def meta_path(self, key: ScanKey) -> Path:
        return self._dir(key) / "meta.json"

    def endpoints_path(self, key: ScanKey) -> Path:
        return self._dir(key) / "endpoints.json"

    def findings_path(self, key: ScanKey) -> Path:
        return self._dir(key) / "findings.json"

    # ------------------------------------------------------------- writes
    def save(
        self,
        key: ScanKey,
        endpoints: list,
        findings: list[Finding],
        *,
        extra_meta: dict | None = None,
    ) -> Path:
        """Persist a scan entry. Returns the entry directory.

        ``endpoints`` may be :class:`Endpoint` objects or plain dicts; either
        way the file uses the same wrapped format as the orchestrator's
        ``save_results`` so it can be re-loaded with ``load_endpoints``.
        """
        d = self._dir(key)
        d.mkdir(parents=True, exist_ok=True)
        items = [
            e.to_dict() if hasattr(e, "to_dict") else e
            for e in endpoints
        ]
        (d / "endpoints.json").write_text(
            json.dumps({
                "schema_version": "1.0",
                "endpoint_count": len(items),
                "endpoints": items,
            }, indent=2, default=str)
        )
        (d / "findings.json").write_text(
            json.dumps({
                "schema_version": "1.0",
                "finding_count": len(findings),
                "findings": [f.to_dict() for f in findings],
            }, indent=2, default=str)
        )
        meta = {
            "schema_version": SCHEMA_VERSION,
            "target_url": key.target_url,
            "use_ffuf": key.use_ffuf,
            "scope_allow": list(key.scope_allow),
            "scope_deny": list(key.scope_deny),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "endpoint_count": len(items),
            "finding_count": len(findings),
        }
        if extra_meta:
            meta.update(extra_meta)
        (d / "meta.json").write_text(json.dumps(meta, indent=2, default=str))
        logger.info("cache write: %s (%d endpoints, %d findings)",
                    key.digest(), len(items), len(findings))
        return d

    def has(self, key: ScanKey) -> bool:
        """True iff a valid, schema-compatible entry exists for ``key``."""
        return self._valid(key, endpoints=True, findings=True)

    def has_endpoints(self, key: ScanKey) -> bool:
        return self._valid(key, endpoints=True, findings=True) or (
            self._valid(key, endpoints=True, findings=False)
        )

    def load_endpoints(self, key: ScanKey) -> list | None:
        """Endpoints for ``key`` as a list of dicts, or None on miss."""
        p = self.endpoints_path(key)
        if not p.is_file() or self._schema_ok(key) is False:
            return None
        try:
            raw = json.loads(p.read_text())
            items = raw.get("endpoints", []) if isinstance(raw, dict) else raw
            return list(items)
        except (json.JSONDecodeError, OSError, AttributeError) as exc:
            logger.warning("cache endpoints unreadable: %s", exc)
            return None

    def load_findings(self, key: ScanKey) -> list[Finding] | None:
        p = self.findings_path(key)
        if not p.is_file() or self._schema_ok(key) is False:
            return None
        try:
            raw = json.loads(p.read_text())
            items = raw.get("findings", []) if isinstance(raw, dict) else raw
            return [Finding.from_dict(i) for i in items]
        except (json.JSONDecodeError, OSError, KeyError, TypeError) as exc:
            logger.warning("cache findings unreadable: %s", exc)
            return None

    def meta(self, key: ScanKey) -> dict | None:
        p = self.meta_path(key)
        if not p.is_file():
            return None
        try:
            return json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            return None

    def clear(self) -> int:
        """Remove local entries; returns number of keys cleared."""
        if not self.root.is_dir():
            return 0
        n = sum(1 for d in self.root.iterdir() if d.is_dir())
        for d in self.root.iterdir():
            if d.is_dir():
                for f in d.iterdir():
                    if f.is_file():
                        f.unlink()
                d.rmdir()
        return n

    # ------------------------------------------------------------- helpers
    def _schema_ok(self, key: ScanKey) -> bool | None:
        """True if meta schema matches, False on mismatch, None if no meta."""
        m = self.meta(key)
        if m is None:
            return None  # no meta -> don't use it to exclude
        return m.get("schema_version") == SCHEMA_VERSION

    def _valid(self, key: ScanKey, *, endpoints: bool, findings: bool) -> bool:
        if not self._dir(key).is_dir():
            return False
        if (endpoints and not self.endpoints_path(key).is_file()):
            return False
        if (findings and not self.findings_path(key).is_file()):
            return False
        sk = self._schema_ok(key)
        return sk is not False  # None (no meta) still allowed for older entries