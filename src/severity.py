"""CVSS-like severity scoring for Findings.

This is a lightweight, opinionated scoring model — not a full CVSS 3.1
calculator. Inputs:
  - category base score (intrinsic severity of the vuln class)
  - detector confidence (0-1)
  - evidence strength (length + presence of proof markers)
  - AI confidence adjustment (from analyze_finding), if present
  - AI false-positive flag (down-weights score toward 0)

Output: float in [0.0, 10.0] plus a label band.
"""
from __future__ import annotations

from src.vuln_models import Finding


# Category base scores on the CVSS-like 0-10 scale.
CATEGORY_BASE: dict[str, float] = {
    "sqli": 9.0,   # direct data exfil / RCE potential
    "nosqli": 8.0,  # NoSQL injection — auth bypass / data disclosure
    "ssrf": 7.5,   # internal network access + cloud-metadata risk
    "idor": 6.5,   # horizontal/vertical authz bypass
    "xxe": 7.5,    # file read / SSRF via XML
    "deserialization": 8.5,  # RCE / object-graph attacks
    "xss": 6.0,     # reflected/stored XSS — session theft
    "auth_broken": 7.0,  # credential compromise / bypass
    "anti_automation": 5.0,  # brute-force / scraping enabled
    "data_exposure": 6.0,  # PII / secrets in plaintext
    "input_validation": 5.5,  # business-logic abuse / DoS
    "bac": 7.0,           # admin endpoints without auth, method-override bypass
    "stored_xss": 7.5,      # stored XSS — every visitor of the page is hit
    "redirect": 4.5,  # open redirect — phishing pivot
    "component": 5.0,  # known-CVE surface — depends on which CVE
    "obscurity": 3.5,  # weak defense-in-depth
    "observability": 4.0,  # poor logging — incident blindness
    "crypto": 6.0,  # cleartext transport / missing Secure — data exposure
    "auth": 5.5,    # weak session cookie flags — session hijacking
    "misconfig": 4.5,  # missing security headers — defense weakening
    "sensitive": 5.0,  # exposed admin/sensitive paths — access disclosure
    "outdated": 4.0,   # version disclosure — CVE targeting
}

# Evidence markers that strongly suggest proof vs. blind guess.
PROOF_MARKERS = (
    "<script>",
    "alert(",
    "onerror=",
    "onload=",
    "ORA-",
    "MySQL",
    "sqlite",
    "syntax error",
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "warning: mysql",
    "pg_query",
    "psql:",
    "internal server error",
    "stacktrace",
    "traceback",
    "connection refused",
    "metadata",
    "169.254.169.254",
    "127.0.0.1",
    "localhost",
    "different user_id",
    "different response",
    "missing authorization",
)


def _evidence_strength(evidence: str) -> float:
    """Return a [0, 1] score based on evidence length + proof markers.

    Long, marker-rich evidence looks more like real exploitation. Very
    short or marker-free evidence looks like a blind match.
    """
    if not evidence:
        return 0.0
    text = evidence.lower()
    marker_hits = sum(1 for m in PROOF_MARKERS if m.lower() in text)
    # Length saturates at ~400 chars; markers saturate at 3.
    length_score = min(1.0, len(evidence) / 400.0)
    marker_score = min(1.0, marker_hits / 3.0)
    # Weight markers more heavily than raw length.
    return 0.4 * length_score + 0.6 * marker_score


def score_finding(finding: Finding) -> float:
    """Return a 0.0-10.0 CVSS-like score for a Finding.

    Pipeline:
      base = CATEGORY_BASE[category]
      base += evidence_modifier (max +1.0)
      base -= confidence_gap_penalty (max -2.0; tiny if conf>=0.7)
      apply AI adjustments from finding.raw if present
      clamp to [0.0, 10.0]
    """
    base = CATEGORY_BASE.get(finding.category.lower(), 5.0)
    evidence_mod = _evidence_strength(finding.evidence) * 1.0

    # Confidence gap: low confidence = bigger penalty.
    if finding.confidence >= 0.85:
        conf_gap = 0.0
    elif finding.confidence >= 0.7:
        conf_gap = 0.5
    elif finding.confidence >= 0.5:
        conf_gap = 1.0
    else:
        conf_gap = 2.0
    score = base + evidence_mod - conf_gap

    # AI adjustments stored on finding.raw by analyze_finding().
    raw = finding.raw or {}
    if raw.get("ai_false_positive") is True:
        # Verifier marked it as a likely FP -> floor into the Low band.
        score = min(score, 1.0)
    adj = raw.get("ai_confidence_adj")
    if isinstance(adj, (int, float)):
        # Treat each 0.1 delta as ±0.3 severity nudge, capped at ±1.5.
        score += max(-1.5, min(1.5, float(adj) * 3.0))

    return max(0.0, min(10.0, score))


def label_for(score: float) -> str:
    """Map a numeric score to a severity band label."""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Info"


def score_with_label(finding: Finding) -> tuple[float, str]:
    """Convenience wrapper returning (score, label)."""
    s = score_finding(finding)
    return s, label_for(s)


def severity_summary(findings: list[Finding]) -> dict[str, int]:
    """Count findings per severity band for report headers."""
    summary: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        _, label = score_with_label(f)
        summary[label] += 1
    return summary