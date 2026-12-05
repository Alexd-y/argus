"""ARGUS → Ragnarøk field mapping (PROMPT-ragnarok-report-suite §4.2).

Pure, deterministic helpers that derive the Ragnarøk-schema fields a finding does
NOT store natively: a stable weakness id, a category slug/label, a suggested
owner, a normalized risk score and the ISO 27001 / SOC 2 framework mappings. No
I/O, no DB, no LLM — every output is a function of the finding plus the tenant id,
so re-scans produce identical weakness ids (required for the Full Report
"Count / First Seen" column and re-scan diffs).

All helpers accept either a plain ``dict`` (finding projection) or a pydantic
``Finding`` (duck-typed via :func:`_field`), so the JSON / HTML / MD / CSV
renderers can all share one mapping.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from src.reports.framework_mapping import map_finding_frameworks

# --------------------------------------------------------------------------- #
# Category taxonomy — (CAT code, slug, human label). CAT feeds the weakness id
# (RGN-{CAT}-{NNNN}); slug/label match the reference vocabulary.
# --------------------------------------------------------------------------- #
_CATEGORIES: dict[str, tuple[str, str]] = {
    "NET": ("network-exposure", "Network exposure"),
    "WEB": ("web-security", "HTTP / web security"),
    "TLS": ("transport-security", "TLS / transport security"),
    "EML": ("email-security", "Email security"),
    "DNS": ("dns-domain-security", "DNS / domain security"),
    "VULN": ("vulnerability-management", "Vulnerable software"),
    "CLOUD": ("cloud-security", "Cloud security"),
    "ID": ("identity-exposure", "Exposed identity"),
}
_DEFAULT_CAT = "WEB"

# Suggested owner per category (exact strings from the reference owner table).
_OWNER_BY_CAT: dict[str, str] = {
    "NET": "Network / Infrastructure",
    "WEB": "Application / Web",
    "TLS": "Web / Infrastructure",
    "EML": "Email / DNS",
    "DNS": "DNS / Infrastructure",
    "VULN": "System Owner / Vulnerability Management",
    "CLOUD": "Cloud Security / Infrastructure",
    "ID": "Application Security / IT",
}

# Ordered keyword rules — first CAT whose pattern matches the finding text wins.
# Specific categories are checked before the generic web catch-all.
_CATEGORY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("EML", re.compile(r"\b(spf|dmarc|dkim|mail\b|e-?mail|\bmx\b|bimi|mta-sts)\b", re.I)),
    ("DNS", re.compile(r"\b(dnssec|\bdns\b|name ?server|\bsoa\b|zone transfer|axfr|ns record|domain security)\b", re.I)),
    ("TLS", re.compile(r"\b(tls|ssl|cipher|certificate|\bhsts\b|strict-transport|transport security|heartbleed|poodle|ocsp)\b", re.I)),
    ("CLOUD", re.compile(r"\b(s3 bucket|bucket|\baws\b|\bgcp\b|azure|kubernetes|k8s|cloud storage|iam role|container registry)\b", re.I)),
    ("NET", re.compile(r"\b(port|rdp|remote desktop|\bssh\b|\bsmb\b|\bftp\b|telnet|exposed service|open service|exposed to the internet|internet[- ]exposed|network exposure|firewall|\bvnc\b|database exposed|3389|open port)\b", re.I)),
    ("VULN", re.compile(r"\b(cve-|outdated|end[- ]of[- ]life|\beol\b|vulnerable version|known vulnerability|unpatched|outdated software|vulnerable software)\b", re.I)),
    ("WEB", re.compile(r"\b(header|\bcsp\b|cookie|\bxss\b|injection|\bcsrf\b|\bcors\b|clickjack|x-frame|referrer-policy|permissions-policy|directory listing|http|web|redirect|content-security)\b", re.I)),
)

# weaknessType buckets (reference vocabulary).
_WTYPE_VULNERABILITY = "vulnerability"
_WTYPE_EXPOSURE = "exposure"
_WTYPE_MISCONFIG = "security-misconfiguration"

_SEV_SCORE: dict[str, float] = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 2.0,
    "info": 1.0,
    "informational": 1.0,
}

_CWE_RE = re.compile(r"(\d{1,6})")
_WS_RE = re.compile(r"\s+")
_NONWORD_RE = re.compile(r"[^a-z0-9]+")


def _field(finding: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from a dict finding or a pydantic/attr finding."""
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _text_blob(finding: Any) -> str:
    """Concatenate the free-text fields used for category classification."""
    parts = [
        str(_field(finding, "title", "") or ""),
        str(_field(finding, "description", "") or ""),
        str(_field(finding, "owasp_category", "") or ""),
        str(_field(finding, "affected_layer", "") or ""),
    ]
    tags = _field(finding, "tags", None)
    if isinstance(tags, (list, tuple)):
        parts.extend(str(t) for t in tags)
    return " ".join(parts)


def category_code(finding: Any) -> str:
    """Classify a finding into a CAT code via ordered keyword rules.

    A finding that already carries a ragnarok-style ``category`` slug is honored
    first (round-trips the sample data); otherwise the text is matched.
    """
    explicit = str(_field(finding, "category", "") or "").strip().lower()
    if explicit:
        for cat, (slug, _label) in _CATEGORIES.items():
            if explicit in (slug, cat.lower()):
                return cat
    blob = _text_blob(finding)
    for cat, pattern in _CATEGORY_RULES:
        if pattern.search(blob):
            return cat
    return _DEFAULT_CAT


def category_slug(finding: Any) -> str:
    return _CATEGORIES[category_code(finding)][0]


def category_label(finding: Any) -> str:
    return _CATEGORIES[category_code(finding)][1]


def normalize_title(title: str) -> str:
    """Normalize a title for stable id derivation.

    Lowercase, strip a trailing ``— host`` / ``- https://…`` qualifier (so the same
    weakness on different hosts shares an id), collapse non-alphanumerics to single
    spaces. Deterministic and ASCII-only.
    """
    t = str(title or "").lower()
    # Drop a trailing " — <target>" / " - <target>" qualifier.
    t = re.split(r"\s[—–-]\s", t)[0]
    t = _NONWORD_RE.sub(" ", t)
    return _WS_RE.sub(" ", t).strip()


def weakness_id(tenant_id: str | None, finding: Any) -> str:
    """Stable ``RGN-{CAT}-{NNNN}`` id for a finding.

    NNNN is derived from a SHA-256 of ``(tenant, CAT, normalized_title)`` → 0001-9999,
    so the same weakness keeps its id across re-scans (Count / First Seen, diffs).
    Uses hashlib (not the salted built-in ``hash``) for cross-process stability.
    """
    cat = category_code(finding)
    norm = normalize_title(str(_field(finding, "title", "") or ""))
    key = f"{tenant_id or ''}|{cat}|{norm}".encode()
    digest = hashlib.sha256(key).hexdigest()
    n = int(digest, 16) % 9999 + 1  # 1..9999
    return f"RGN-{cat}-{n:04d}"


def _cvss_value(finding: Any) -> float | None:
    for key in ("cvss_score", "cvss"):
        raw = _field(finding, key, None)
        if raw is None:
            continue
        try:
            val = float(raw)
        except (TypeError, ValueError):
            continue
        if val > 0:
            return max(0.0, min(10.0, val))
    return None


def risk_score(finding: Any) -> float:
    """Risk score (0-10): CVSS base when present, else a per-severity band value.

    Band representatives (documented in §4.2): critical 9.0, high 7.0, medium 4.0,
    low 2.0, info 1.0. CVSS, when present and > 0, overrides the band and is
    clamped to [0, 10]. Rounded to one decimal.
    """
    cvss = _cvss_value(finding)
    if cvss is not None:
        return round(cvss, 1)
    sev = str(_field(finding, "severity", "") or "").strip().lower()
    return round(_SEV_SCORE.get(sev, 1.0), 1)


def weakness_type(finding: Any) -> str:
    """One of exposure | vulnerability | security-misconfiguration."""
    cat = category_code(finding)
    blob = _text_blob(finding).lower()
    if cat == "VULN" or _field(finding, "cve", None) or re.search(r"\bcve-\d", blob):
        return _WTYPE_VULNERABILITY
    if cat in ("NET", "ID") or "exposed" in blob or "exposure" in blob:
        return _WTYPE_EXPOSURE
    return _WTYPE_MISCONFIG


def suggested_owner(finding: Any) -> str:
    """Suggested remediation owner from the finding's category."""
    owner = _field(finding, "owner_team", None)
    if owner and str(owner).strip():
        return str(owner).strip()
    return _OWNER_BY_CAT[category_code(finding)]


def _finding_as_framework_input(finding: Any) -> dict[str, Any]:
    """map_finding_frameworks expects a dict with cwe / vuln_type."""
    return {
        "cwe": _field(finding, "cwe", None),
        "vuln_type": _field(finding, "vuln_type", None)
        or _field(finding, "weakness_type", None),
    }


def framework_mappings(finding: Any) -> dict[str, list[dict[str, str]]]:
    """Group control mappings into ``{iso27001:[{id,name}], soc2:[{id,name}]}``."""
    out: dict[str, list[dict[str, str]]] = {"iso27001": [], "soc2": []}
    for ctrl in map_finding_frameworks(_finding_as_framework_input(finding)):
        fw = str(ctrl.get("framework", "")).strip().lower()
        if fw not in out:
            out[fw] = []
        out[fw].append({"id": ctrl.get("control_id", ""), "name": ctrl.get("control_name", "")})
    return out


# Top-level ``frameworks[]`` block (§4.1) — static, matches the reference schema.
_TOP_LEVEL_FRAMEWORKS: tuple[dict[str, str], ...] = (
    {
        "id": "iso27001",
        "name": "ISO/IEC 27001:2022",
        "type": "ISMS",
        "mappingBasis": "Clauses 4-10 and Annex A reference controls",
    },
    {
        "id": "soc2",
        "name": "AICPA SOC 2 Trust Services Criteria",
        "type": "attestation-criteria",
        "mappingBasis": "2017 Trust Services Criteria with revised points of focus (2022)",
    },
)


def top_level_frameworks() -> list[dict[str, str]]:
    """The report-level ``frameworks[]`` list."""
    return [dict(fw) for fw in _TOP_LEVEL_FRAMEWORKS]


def cwe_number(finding: Any) -> str | None:
    raw = _field(finding, "cwe", None)
    if raw is None:
        return None
    m = _CWE_RE.search(str(raw))
    return m.group(1) if m else None


__all__ = [
    "category_code",
    "category_slug",
    "category_label",
    "normalize_title",
    "weakness_id",
    "risk_score",
    "weakness_type",
    "suggested_owner",
    "framework_mappings",
    "top_level_frameworks",
    "cwe_number",
]
