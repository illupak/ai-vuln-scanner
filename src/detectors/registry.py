"""Detector registry: map category id -> Detector subclass and instantiate."""

from __future__ import annotations

import requests

from src.config import Settings
from src.detectors.base import Detector, ALL_CATEGORIES

# Registered lazily by each detector module via `register()`.
_REGISTRY: dict[str, type[Detector]] = {}


def register(cls: type[Detector]) -> type[Detector]:
    """Class decorator: add a Detector subclass to the registry by category."""
    if not cls.category:
        raise ValueError(f"{cls.__name__} must define a non-empty `category`")
    if cls.category in _REGISTRY:
        raise ValueError(f"detector category already registered: {cls.category}")
    _REGISTRY[cls.category] = cls
    return cls


def registered_categories() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


def get_detector_class(category: str) -> type[Detector] | None:
    return _REGISTRY.get(category)


def build_detectors(settings: Settings | None = None,
                    session: requests.Session | None = None,
                    categories: list[str] | None = None) -> dict[str, Detector]:
    """Instantiate one detector per registered category.

    If `categories` is given, only those categories are instantiated; this
    is how the detection engine lets callers scope to a subset (e.g.
    "only run XSS" for quick smoke tests).
    """
    if categories is None:
        requested = sorted(_REGISTRY.keys())
    else:
        unknown = [c for c in categories if c not in _REGISTRY]
        if unknown:
            raise ValueError(f"unknown detector categories: {unknown}")
        requested = sorted(categories)
    return {
        cat: cls(settings=settings, session=session)
        for cat, cls in ((c, _REGISTRY[c]) for c in requested)
    }
