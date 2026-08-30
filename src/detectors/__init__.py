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
from src.detectors import anti_automation  # noqa: E402,F401
from src.detectors import auth_broken  # noqa: E402,F401
from src.detectors import data_exposure  # noqa: E402,F401
from src.detectors import redirect  # noqa: E402,F401
from src.detectors import bac  # noqa: E402,F401
from src.detectors import component  # noqa: E402,F401
from src.detectors import xxe  # noqa: E402,F401
from src.detectors import input_validation  # noqa: E402,F401
from src.detectors import deserialization  # noqa: E402,F401
from src.detectors import obscurity  # noqa: E402,F401
from src.detectors import observability  # noqa: E402,F401
from src.detectors import stored_xss  # noqa: E402,F401
from src.detectors import nosqli  # noqa: E402,F401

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
    "anti_automation",
    "auth_broken",
    "data_exposure",
    "redirect",
    "bac",
    "component",
    "xxe",
    "input_validation",
    "deserialization",
    "obscurity",
    "observability",
    "stored_xss",
    "nosqli",
]