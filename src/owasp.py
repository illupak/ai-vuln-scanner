"""OWASP Top 10 (2021) taxonomy and mapping helpers.

Every detector category maps to one OWASP Top 10 2021 entry so findings can
be grouped and reported per OWASP category. Categories without an automated
detector (e.g. A04 Insecure Design) are listed here as "manual" so reports can
show honest coverage.
"""
from __future__ import annotations

# OWASP Top 10 2021: code -> (short name, one-line description)
OWASP_TOP10_2021: dict[str, tuple[str, str]] = {
    "A01": (
        "Broken Access Control",
        "Restrictions on authenticated users are not properly enforced — "
        "IDOR, missing authorization checks, privilege escalation.",
    ),
    "A02": (
        "Cryptographic Failures",
        "Sensitive data exposed due to weak or missing encryption — "
        "cleartext transport, weak ciphers, missing cookie Secure flag.",
    ),
    "A03": (
        "Injection",
        "Untrusted input executed as code/query — SQLi, XSS, command "
        "injection, template injection.",
    ),
    "A04": (
        "Insecure Design",
        "Missing or ineffective control design — threat modelling gaps, "
        "rate-limit absence, business-logic flaws. (Manual review.)",
    ),
    "A05": (
        "Security Misconfiguration",
        "Insecure default or misconfigured stack — missing security "
        "headers, verbose errors, directory listing, open cloud storage.",
    ),
    "A06": (
        "Vulnerable and Outdated Components",
        "Using components with known vulnerabilities — outdated libraries, "
        "unpatched frameworks, version disclosure.",
    ),
    "A07": (
        "Identification and Authentication Failures",
        "Broken authentication/session management — weak session cookies, "
        "missing HttpOnly/SameSite, credential stuffing.",
    ),
    "A08": (
        "Software and Data Integrity Failures",
        "Code and data not protected against integrity violations — "
        "insecure deserialization, missing signature verification. "
        "(Manual review.)",
    ),
    "A09": (
        "Security Logging and Monitoring Failures",
        "Attackers can go undetected — missing logs, no alerting, "
        "inadequate monitoring. (Manual review.)",
    ),
    "A10": (
        "Server-Side Request Forgery",
        "Server-side fetches are attacker-controlled — internal network "
        "pivoting, cloud-metadata access.",
    ),
}

# Detector category -> OWASP Top 10 2021 code.
CATEGORY_TO_OWASP: dict[str, str] = {
    "xss": "A03",
    "sqli": "A03",
    "nosqli": "A03",  # NoSQL injection — Injection family
    "idor": "A01",
    "ssrf": "A10",
    "misconfig": "A05",
    "sensitive": "A05",
    "crypto": "A02",
    "auth": "A07",
    "outdated": "A06",
    # Session 16 expansion.
    "anti_automation": "A04",  # OWASP API4 / WSTG: missing rate-limit / captcha
    "auth_broken": "A07",       # Weak password / default creds / JWT none
    "data_exposure": "A02",     # Sensitive Data Exposure (legacy A02)
    "redirect": "A01",          # Unvalidated Redirects -> Broken Access Control
    "bac": "A01",              # Broken Access Control (admin endpoints / method-override)
    "component": "A06",         # Vulnerable & Outdated Components
    "xxe": "A03",               # XML External Entity -> Injection
    "input_validation": "A03",  # Improper Input Validation -> Injection family
    "deserialization": "A08",   # Software & Data Integrity Failures
    "obscurity": "A05",         # Security through Obscurity -> Misconfig
    "observability": "A09",     # Security Logging & Monitoring Failures
    "stored_xss": "A03",      # Stored XSS — Injection
}

# Categories that have an automated detector in this tool.
AUTOMATED_CATEGORIES: tuple[str, ...] = tuple(sorted(CATEGORY_TO_OWASP))


def owasp_code_for(category: str) -> str:
    """Return the OWASP 2021 code for a detector category ('' if unknown)."""
    return CATEGORY_TO_OWASP.get((category or "").lower(), "")


def owasp_name(code: str) -> str:
    """Return the short OWASP name for a code like 'A05'."""
    code = (code or "").upper()
    if ":" in code:
        code = code.split(":", 1)[0]
    return OWASP_TOP10_2021.get(code, ("Unknown",))[0]


def owasp_label(code: str) -> str:
    """Return 'A05:2021 – Security Misconfiguration' style label."""
    code = (code or "").upper()
    if ":" in code:
        code = code.split(":", 1)[0]
    if code not in OWASP_TOP10_2021:
        return code or "Unknown"
    return f"{code}:2021 – {OWASP_TOP10_2021[code][0]}"


def owasp_description(code: str) -> str:
    """Return the one-line description for an OWASP code."""
    code = (code or "").upper().split(":", 1)[0]
    return OWASP_TOP10_2021.get(code, ("", ""))[1]


def owasp_code_for_finding(finding) -> str:
    """Return the effective OWASP code for a Finding (its own or derived)."""
    code = (getattr(finding, "owasp", "") or "").strip()
    return code or owasp_code_for(getattr(finding, "category", ""))


def coverage_summary(findings: list) -> list[dict]:
    """Summarize findings per OWASP entry for report coverage tables.

    Returns a list of dicts (one per OWASP 2021 entry) with:
      code, name, automated (bool), finding_count, categories (set of
      detector categories that produced findings under this code).
    """
    counts: dict[str, int] = {}
    cats: dict[str, set] = {}
    for f in findings:
        code = owasp_code_for_finding(f)
        if not code:
            continue
        counts[code] = counts.get(code, 0) + 1
        cats.setdefault(code, set()).add(getattr(f, "category", "?"))
    rows = []
    for code in sorted(OWASP_TOP10_2021):
        name = OWASP_TOP10_2021[code][0]
        automated = code in set(CATEGORY_TO_OWASP.values())
        rows.append({
            "code": code,
            "name": name,
            "automated": automated,
            "finding_count": counts.get(code, 0),
            "categories": sorted(cats.get(code, set())),
        })
    return rows
