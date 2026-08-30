"""Detector base class and categorical constants."""
from __future__ import annotations

from abc import ABC, abstractmethod

import requests

from src.config import Settings, load_settings
from src.http_client import (
    Response,
    build_session,
    grab,
    post_json,
    probe_method,
)
from src.models import Endpoint
from src.vuln_models import Finding

# Canonical category ids (used across registry, AI analyzer, and reports).
XSS = "xss"
SQLI = "sqli"
IDOR = "idor"
SSRF = "ssrf"
MISCONFIG = "misconfig"
SENSITIVE = "sensitive"
CRYPTO = "crypto"
AUTH = "auth"
OUTDATED = "outdated"
# Session 16: broader OWASP/ASVS-aligned coverage.
ANTIAUTOMATION = "anti_automation"
AUTH_BROKEN = "auth_broken"
DATA_EXPOSURE = "data_exposure"
REDIRECT = "redirect"
BAC = "bac"
COMPONENT = "component"
XXE = "xxe"
INPUT_VALIDATION = "input_validation"
DESERIALIZATION = "deserialization"
OBSCURITY = "obscurity"
OBSERVABILITY = "observability"
STORED_XSS = "stored_xss"
NOSQLI = "nosqli"
ALL_CATEGORIES = (
    XSS, SQLI, IDOR, SSRF, MISCONFIG, SENSITIVE, CRYPTO, AUTH, OUTDATED,
    ANTIAUTOMATION, AUTH_BROKEN, DATA_EXPOSURE, REDIRECT, BAC, COMPONENT, XXE,
    INPUT_VALIDATION, DESERIALIZATION, OBSCURITY, OBSERVABILITY, STORED_XSS,
    NOSQLI,
)


class Detector(ABC):
    """Base type for all vulnerability detectors.

    A detector owns a shared HTTP session and inspects one Endpoint at a time,
    returning zero or more Findings. Subclasses implement `scan`.
    """

    name: str = ""
    category: str = ""

    def __init__(self, settings: Settings | None = None,
                 session: requests.Session | None = None) -> None:
        self.settings = settings or load_settings()
        self.session = session or build_session(self.settings)

    @abstractmethod
    def scan(self, endpoint: Endpoint) -> list[Finding]:
        """Run the detection logic against one endpoint. Returns findings."""
        raise NotImplementedError

    # -------- shared helpers -------------------------------------------------
    def fetch(self, url: str, **kwargs) -> Response | None:
        """GET a URL via the shared client; returns None on network failure.

        Pass-through kwargs are forwarded to grab(). Set raise_for_status=False
        when you want to inspect error response bodies (e.g. SQLi detection).
        """
        try:
            return grab(url, session=self.session, settings=self.settings, **kwargs)
        except requests.RequestException:
            return None

    def post(self, url: str, **kwargs) -> Response | None:
        """POST a JSON body (or arbitrary data) via the shared client.

        Pass-through kwargs are forwarded to post_json(); callers can pass
        json_body=... or data=... (with headers={'Content-Type': ...} for raw
        XML payloads). Returns None on network failure.
        """
        try:
            return post_json(url, session=self.session, settings=self.settings,
                             **kwargs)
        except requests.RequestException:
            return None

    def probe(self, url: str, method: str, **kwargs) -> Response | None:
        """Issue a single non-GET request (TRACE/OPTIONS/PUT/HEAD/...).

        Pass-through kwargs are forwarded to probe_method(). Returns None on
        network failure or unsupported method.
        """
        try:
            return probe_method(url, method, session=self.session,
                                settings=self.settings, **kwargs)
        except requests.RequestException:
            return None

    def _finding(self, endpoint: Endpoint, **overrides) -> Finding:
        base = Finding(
            name=self.name,
            category=self.category,
            url=endpoint.url,
            method=endpoint.method,
            detector=self.__class__.__name__,
            description=overrides.pop("description", self.name),
        )
        if "owasp" not in overrides:
            from src.owasp import owasp_code_for
            base.owasp = owasp_code_for(self.category)
        for k, v in overrides.items():
            setattr(base, k, v)
        return base