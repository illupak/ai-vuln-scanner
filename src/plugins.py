"""Plugin discovery and loading.

A plugin is a Python module dropped into a plugins directory. Importing the
module is enough to activate it: detector plugins use ``@register`` from
``src.detectors.registry`` and AI-provider plugins use ``@register_provider``
from ``src.ai_providers.registry``.

Loading is fault-tolerant: one broken plugin logs an error and is skipped,
the rest still load. No third-party import side effects are required.
"""
from __future__ import annotations

import importlib.util
import logging
import sys
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class PluginLoadResult:
    """Outcome of loading a single plugin module."""

    name: str
    loaded: bool
    error: str = ""


def discover_plugin_files(plugins_dir: str | Path) -> list[Path]:
    """Return importable ``*.py`` plugin files, skipping dunder/private names."""
    d = Path(plugins_dir)
    if not d.is_dir():
        return []
    return sorted(
        p
        for p in d.iterdir()
        if p.suffix == ".py"
        and not p.name.startswith("_")
        and not p.name.startswith(".")
    )


def load_plugin_file(path: str | Path) -> PluginLoadResult:
    """Import a single plugin file; report failure instead of raising."""
    p = Path(path)
    try:
        module_name = f"ai_vuln_plugin_{p.stem}"
        spec = importlib.util.spec_from_file_location(module_name, p)
        if spec is None or spec.loader is None:
            return PluginLoadResult(p.stem, False, "no loader for file")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return PluginLoadResult(p.stem, True)
    except Exception as exc:  # noqa: BLE001 — plugin errors must not kill the scan
        logger.warning("plugin %s failed to load: %s", p.name, exc)
        return PluginLoadResult(p.stem, False, str(exc))


def load_plugins(plugins_dir: str | Path | None) -> list[PluginLoadResult]:
    """Import every plugin in ``plugins_dir``; return per-plugin outcomes.

    Missing/empty dir is a no-op (returns []). Failures are collected, not
    raised, so a bad plugin can never disable a scan.
    """
    if not plugins_dir:
        return []
    results: list[PluginLoadResult] = []
    for f in discover_plugin_files(plugins_dir):
        results.append(load_plugin_file(f))
    loaded = sum(1 for r in results if r.loaded)
    if results:
        logger.info("plugins: %d loaded, %d failed from %s",
                    loaded, len(results) - loaded, plugins_dir)
    return results
