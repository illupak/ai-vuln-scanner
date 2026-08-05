"""Unified models for discovery and findings."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class DiscoverySource(str, Enum):
    CRAWLER = "crawler"
    FFUF = "ffuf"
    MANUAL = "manual"


@dataclass(frozen=True)
class Endpoint:
    """A discovered URL/resource on the target."""
    url: str
    method: str = "GET"
    source: DiscoverySource = DiscoverySource.CRAWLER
    depth: int = 0
    params: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    status_code: int = 0
    content_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Endpoint":
        # Handle enum conversion
        if "source" in data and isinstance(data["source"], str):
            data["source"] = DiscoverySource(data["source"])
        return cls(**data)
