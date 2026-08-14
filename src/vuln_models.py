"""Shared vulnerability models.

The `Finding` is the unit of output produced by every detector and consumed by
the AI analyzer, severity scorer, and report writers.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Finding:
    """A single detected (candidate) vulnerability.

    `severity` is a CVSS-like 0.0-10.0 score assigned later in the pipeline;
    detectors only set `confidence` (0.0-1.0). AI analyzers may adjust both.
    """

    name: str                       # human name, e.g. "Cross-Site Scripting (XSS)"
    category: str                   # machine id: xss | sqli | idor | ssrf | ...
    url: str                        # endpoint the issue was found on
    method: str = "GET"
    param: str = ""                 # parameter that was exercised (if any)
    owasp: str = ""                 # OWASP Top 10 2021 code, e.g. "A03" (derived from category when empty)
    severity: float = 0.0           # CVSS-like 0-10, filled by later stages
    confidence: float = 0.0         # 0.0-1.0 detector confidence
    evidence: str = ""              # snippet proving the issue
    description: str = ""
    remediation: str = ""
    detector: str = ""              # which detector found it
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**data)