"""Detector package."""
from src.detectors.base import Detector, ALL_CATEGORIES
from src.detectors.registry import (
    register,
    registered_categories,
    get_detector_class,
    build_detectors,
)

# Importing detector modules triggers their @register decorators, populating
# the registry at package import time.
from src.detectors import xss  # noqa: E402,F401
from src.detectors import sqli  # noqa: E402,F401
from src.detectors import idor  # noqa: E402,F401
from src.detectors import ssrf  # noqa: E402,F401
from src.detectors import misconfig  # noqa: E402,F401
from src.detectors import crypto  # noqa: E402,F401
from src.detectors import auth  # noqa: E402,F401
from src.detectors import outdated  # noqa: E402,F401
from src.detectors import path  # noqa: E402,F401

__all__ = [
    "Detector",
    "ALL_CATEGORIES",
    "register",
    "registered_categories",
    "get_detector_class",
    "build_detectors",
    "xss",
    "sqli",
    "idor",
    "ssrf",
    "misconfig",
    "crypto",
    "auth",
    "outdated",
    "path",
]