"""Detector package."""
from src.detectors.base import Detector, ALL_CATEGORIES
from src.detectors.registry import (
    register,
    registered_categories,
    get_detector_class,
    build_detectors,
)

__all__ = [
    "Detector",
    "ALL_CATEGORIES",
    "register",
    "registered_categories",
    "get_detector_class",
    "build_detectors",
]