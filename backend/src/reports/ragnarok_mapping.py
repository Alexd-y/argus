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

import contextlib
import hashlib
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

from src.reports import remediation_kb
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

# Emitted weakness-id prefix per CAT. The internal CAT code is always ≥3 letters so
# the taxonomy stays readable, but the reference weakness ids use the 3-letter
# ``VUL`` prefix for the vulnerability category (RGN-VUL-0001, never RGN-VULN-…).
# category_code() round-trips VUL→VULN when it reads a stored id back.
_PREFIX_BY_CAT: dict[str, str] = {"VULN": "VUL"}


def _emit_prefix(cat: str) -> str:
    """The id prefix emitted for an internal CAT code (VULN→VUL, else identity)."""
    return _PREFIX_BY_CAT.get(cat, cat)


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
# ORDER MATTERS (F2.5 / FA-10 / MAP-CAT-09 / VAL-ID-20):
#   1. EML / DNS first (unambiguous protocol terms).
#   2. WEB-APP *before* NET so a web-app finding phrased "… Exposed to the
#      Internet" (Jenkins script console, object-storage bucket, admin portal,
#      database-dump endpoint) classifies as web-security, not network-exposure.
#      HSTS/CSP/cookies live here (a web/HTTP header is WEB, not TLS).
#   3. NET for the raw service exposures (incl. the Kubernetes API — k8s routes to
#      NET, never CLOUD).
#   4. CLOUD narrowed to provider terms only (never bare "bucket"/"kubernetes").
#   5. TLS (certificate/protocol/cipher), VULN (named CVE / known-vuln), then the
#      generic WEB catch-all.
_WEBAPP_RE = re.compile(
    r"(jenkins|script console|admin portal|administrative web interface|admin interface"
    r"|object storage|\bbucket\b|database dump|\bdb dump\b|sql dump"
    r"|graphql|introspection|api documentation|directory listing|backup archive"
    r"|source map|server status|\bdebug\b|diagnostic|configuration file"
    r"|environment configuration|git repository|repository metadata|\bgit\b"
    r"|publicly accessible|publicly exposed|\bcookie\b|httponly|\bhsts\b"
    r"|strict-transport|content security|content-security|\bcsp\b|referrer-policy"
    r"|permissions-policy|x-frame|clickjack|\bheader\b|redirect to https|http service"
    r"|web server|\bweb\b|version information)",
    re.I,
)
_CATEGORY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "EML",
        re.compile(
            r"(\bspf\b|dmarc|dkim|\bmail\b|e-?mail|\bmx\b|bimi|mta-sts|\bsmtp\b|starttls|mail relay|open .*relay)",
            re.I,
        ),
    ),
    (
        "DNS",
        re.compile(
            r"(dnssec|\bdns\b|name ?server|\bsoa\b|zone transfer|axfr|dangling cname|\bcname\b|wildcard dns|ns record|domain security)",
            re.I,
        ),
    ),
    ("WEB", _WEBAPP_RE),
    (
        "NET",
        re.compile(
            r"(\bport\b|\brdp\b|remote desktop|\bssh\b|\bsmb\b|\bftp\b|telnet|\bvnc\b|redis|elasticsearch|mongodb|\bmysql\b|postgresql|postgres|docker|kubernetes|k8s|\bapi server\b|exposed service|open service|exposed to the internet|internet[- ]exposed|network exposure|firewall|database service|3389|open port)",
            re.I,
        ),
    ),
    (
        "CLOUD",
        re.compile(
            r"(\bs3\b|\baws\b|\bgcp\b|azure|cloud storage|iam role|container registry)", re.I
        ),
    ),
    (
        "TLS",
        re.compile(
            r"(\btls\b|\bssl\b|cipher|certificate|transport security|heartbleed|poodle|\bocsp\b)",
            re.I,
        ),
    ),
    (
        "VULN",
        re.compile(
            r"(cve-|outdated|end[- ]of[- ]life|\beol\b|vulnerable version|known vulnerability|unpatched|outdated software|vulnerable software|version associated with)",
            re.I,
        ),
    ),
    (
        "ID",
        re.compile(
            r"(exposed identity|leaked credential|identity exposure|breached account)", re.I
        ),
    ),
    (
        "WEB2",
        re.compile(
            r"(\bhttp\b|\bweb\b|\bheader\b|injection|\bxss\b|\bcsrf\b|\bcors\b|redirect)", re.I
        ),
    ),
)

# weaknessType buckets (reference vocabulary).
_WTYPE_VULNERABILITY = "vulnerability"
_WTYPE_EXPOSURE = "exposure"
_WTYPE_MISCONFIG = "security-misconfiguration"

# MAP-RISK-16 — the severity band a risk score sits in when the finding has no
# CVSS base. Each band has a floor and a ceiling so stable modifiers (proven
# exploit, KEV, EPSS, confidence) place the score WITHIN the band instead of all
# collapsing onto the floor — ordering inside a severity becomes meaningful and the
# "max risk >= 9.5" exposure escalation can fire without a CVSS vector.
_SEV_BAND: dict[str, tuple[float, float]] = {
    "critical": (9.0, 10.0),
    "high": (7.0, 8.9),
    "medium": (4.0, 6.9),
    "low": (2.0, 3.9),
    "info": (1.0, 1.9),
    "informational": (1.0, 1.9),
}

_CWE_RE = re.compile(r"(\d{1,6})")
_WS_RE = re.compile(r"\s+")
_NONWORD_RE = re.compile(r"[^a-z0-9]+")

# A trailing " — <target>" / " - <target>" qualifier is stripped from a title ONLY
# when <target> is a host / URL / IP (so the same weakness on different hosts shares
# an id), NEVER when it is a descriptive suffix like "- Login Form" (which is part of
# the weakness identity). F2.5 / MAP-WID-07.
_TRAILING_TARGET_RE = re.compile(
    r"\s[—–-]\s+"  # " — " / " – " / " - " separator
    r"(?:"
    r"https?://\S+"  # a URL
    r"|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/\S*)?"  # host[:port][/path]
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/\S*)?"  # IPv4[:port][/path]
    r")\s*$",
    re.I,
)
# Matches a stored RGN id, capturing the whole id, its prefix, and the number.
_RGN_ID_RE = re.compile(r"^(RGN-([A-Z]+)-(\d{4}))$")


def _field(finding: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from a dict finding or a pydantic/attr finding."""
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _class_blob(finding: Any) -> str:
    """Stable classification text: title + OWASP + source tool + tags ONLY.

    F2.5 (MAP-CAT-09 / MAP-WID-07): NEVER include the description — it is stripped
    on locked findings, so a description-driven category/type would flip between
    tiers and break the "same weakness → same id across tiers" invariant.
    """
    tool = _field(finding, "tool_name", None) or ""
    prov = _field(finding, "provenance", None)
    if isinstance(prov, dict):
        tool = tool or prov.get("source_tool", "")
    parts = [
        str(_field(finding, "title", "") or ""),
        str(_field(finding, "owasp_category", "") or ""),
        str(tool or ""),
    ]
    tags = _field(finding, "tags", None)
    if isinstance(tags, (list, tuple)):
        parts.extend(str(t) for t in tags)
    return " ".join(parts)


# Rule codes that are synonyms for an existing CAT (keeps the ordered-rule list
# expressive without inventing a new taxonomy entry).
_CAT_ALIASES = {"WEB2": "WEB"}


def category_code(finding: Any) -> str:
    """Classify a finding into a CAT code via ordered keyword rules.

    A finding that already carries a ragnarok-style ``category`` slug (or a stored
    ``RGN-{CAT}-NNNN`` weakness id) is honored first (round-trips the sample data
    and keeps the id tier-stable); otherwise the stable text (title/OWASP/tool, not
    the description) is matched.
    """
    explicit = str(_field(finding, "category", "") or "").strip().lower()
    if explicit:
        for cat, (slug, _label) in _CATEGORIES.items():
            if explicit in (slug, cat.lower()):
                return cat
    wid = str(_field(finding, "weakness_id", "") or "").strip().upper()
    m = re.match(r"^RGN-([A-Z]+)-\d{4}$", wid)
    if m:
        code = {"VUL": "VULN"}.get(m.group(1), m.group(1))
        if code in _CATEGORIES:
            return code
    blob = _class_blob(finding)
    for cat, pattern in _CATEGORY_RULES:
        if pattern.search(blob):
            return _CAT_ALIASES.get(cat, cat)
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
    # Drop a trailing " — <host/URL/IP>" qualifier only (keep descriptive suffixes).
    t = _TRAILING_TARGET_RE.sub("", t)
    t = _NONWORD_RE.sub(" ", t)
    return _WS_RE.sub(" ", t).strip()


def weakness_id(tenant_id: str | None, finding: Any) -> str:
    """Stable ``RGN-{PREFIX}-{NNNN}`` id for a single finding.

    An explicit, well-formed ``RGN-…`` id already on the finding is returned verbatim
    (keeps a stored/locked id tier- and format-stable). Otherwise NNNN is derived from
    a SHA-256 of ``(tenant, CAT, normalized_title)`` → 0001-9999, so the same weakness
    keeps its id across re-scans (Count / First Seen, diffs). The emitted prefix is the
    3-letter form (VULN→VUL). Uses hashlib (not the salted built-in ``hash``) for
    cross-process stability. For a whole bundle use :func:`assign_weakness_ids`, which
    produces clean sequential per-category numbers shared by all nine files.
    """
    explicit = str(_field(finding, "weakness_id", "") or "").strip().upper()
    if _RGN_ID_RE.match(explicit):
        return explicit
    cat = category_code(finding)
    norm = normalize_title(str(_field(finding, "title", "") or ""))
    key = f"{tenant_id or ''}|{cat}|{norm}".encode()
    digest = hashlib.sha256(key).hexdigest()
    n = int(digest, 16) % 9999 + 1  # 1..9999
    return f"RGN-{_emit_prefix(cat)}-{n:04d}"


def assign_weakness_ids(
    findings: list[Any],
    tenant_id: str | None = None,  # noqa: ARG001 — kept for signature parity with weakness_id
) -> list[str]:
    """Assign clean sequential ``RGN-{PREFIX}-{NNNN}`` ids across a whole report.

    Returns a list of id strings parallel to ``findings``. Numbering is per emitted
    prefix (WEB-0001, WEB-0002, …, NET-0001, …, VUL-0001, …) and deterministic: within
    each prefix bucket findings are ordered by descending risk then normalized title,
    so re-rendering the same set — and every one of the nine bundle files — yields the
    same id for the same weakness. A finding that already carries a well-formed
    ``RGN-…`` id keeps it, and its number is reserved so a derived id never collides
    with it. ``tenant_id`` is accepted for signature parity with :func:`weakness_id`
    (sequential numbering does not depend on it).
    """
    result: list[str | None] = [None] * len(findings)
    used: dict[str, set[int]] = {}
    pending: list[tuple[int, str]] = []  # (index, emitted prefix)
    for i, f in enumerate(findings):
        explicit = str(_field(f, "weakness_id", "") or "").strip().upper()
        m = _RGN_ID_RE.match(explicit)
        if m:
            result[i] = m.group(1)
            used.setdefault(m.group(2), set()).add(int(m.group(3)))
        else:
            pending.append((i, _emit_prefix(category_code(f))))

    def _sort_key(item: tuple[int, str]) -> tuple[str, float, str]:
        idx, prefix = item
        f = findings[idx]
        return (
            prefix,
            -risk_score(f),
            normalize_title(str(_field(f, "title", "") or "")),
        )

    pending.sort(key=_sort_key)
    counters: dict[str, int] = {}
    for idx, prefix in pending:
        n = counters.get(prefix, 0) + 1
        reserved = used.get(prefix, ())
        while n in reserved:
            n += 1
        counters[prefix] = n
        result[idx] = f"RGN-{prefix}-{n:04d}"
    return [r or "" for r in result]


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


def _risk_modifier_fraction(finding: Any) -> float:
    """A 0..1 position within the severity band from stable, deterministic signals.

    MAP-RISK-16 — proven exploit and KEV listing dominate; EPSS and confidence add a
    smaller nudge. All inputs are existing Finding fields, so the score is a pure
    function of the finding and re-scans are identical.
    """
    frac = 0.0
    if _field(finding, "exploit_demonstrated", None):
        frac += 0.5
    if _field(finding, "kev_listed", None):
        frac += 0.4
    epss = _field(finding, "epss_score", None)
    try:
        if epss is not None:
            frac += max(0.0, min(1.0, float(epss))) * 0.3
    except (TypeError, ValueError):
        pass
    conf = str(_field(finding, "confidence", "") or "").strip().lower()
    if conf in ("confirmed", "high"):
        frac += 0.15
    elif conf in ("firm", "medium", "likely"):
        frac += 0.05
    vstatus = (
        str(_field(finding, "validation_status", "") or _field(finding, "validation", "") or "")
        .strip()
        .lower()
    )
    if vstatus == "confirmed":
        frac += 0.1
    return min(1.0, frac)


def risk_score(finding: Any) -> float:
    """Risk score (0-10): the CVSS base when present, else placed within the band.

    MAP-RISK-16 — a CVSS base score is used verbatim (no clamping; CVSS is already
    0-10 by definition) and rounded to one decimal. With no CVSS, the score is
    placed inside the finding's severity band (§4.2: critical 9.0-10, high 7.0-8.9,
    medium 4.0-6.9, low 2.0-3.9, info 1.0-1.9) using :func:`_risk_modifier_fraction`
    so findings in the same severity are ordered by real signal and a strongly
    corroborated critical can reach the 9.5 escalation threshold.
    """
    cvss = _cvss_value(finding)
    if cvss is not None:
        return round(cvss, 1)
    sev = str(_field(finding, "severity", "") or "").strip().lower()
    lo, hi = _SEV_BAND.get(sev, _SEV_BAND["info"])
    score = lo + (hi - lo) * _risk_modifier_fraction(finding)
    return round(max(lo, min(hi, score)), 1)


# MAP-RISK-16 — exposure gauge level/fill/sentence, computed once from the findings
# list so every format renders the same figure. One fill value per label and a
# distinct "No findings" state (the zero-findings and info-only cases are no longer
# conflated). Escalation: one level up if critical+high >= 10 or max risk >= 9.5.
_EXPOSURE_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_EXPOSURE_FILL: dict[str, float] = {
    "none": 0.05,
    "info": 0.16,
    "low": 0.30,
    "medium": 0.52,
    "high": 0.74,
    "critical": 1.0,
}
_EXPOSURE_DISPLAY: dict[str, str] = {
    "none": "No findings",
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def _slug_to_category_label(slug: str | None) -> str | None:
    if not slug:
        return None
    for _code, (cat_slug, label) in _CATEGORIES.items():
        if cat_slug == slug:
            return label
    return None


def exposure_level(findings: Any) -> dict[str, Any]:
    """Exposure gauge descriptor from the rendered finding blocks (§4.4).

    ``findings`` is the ``doc["findings"]`` list (each block carries
    ``ragnarok.severity``/``riskScore``/``category``). Returns
    ``{level, label, fill, summary}``. ``level`` is the highest severity with at
    least one finding, escalated one step when critical+high >= 10 or the maximum
    risk score >= 9.5; ``none`` is a distinct empty state. ``summary`` is the spec
    4.4 sentence with the real critical/high counts, the highest risk score and the
    most-concentrated category.
    """
    blocks = [f for f in (findings or []) if isinstance(f, dict)]
    if not blocks:
        return {
            "level": "none",
            "label": _EXPOSURE_DISPLAY["none"],
            "fill": _EXPOSURE_FILL["none"],
            "summary": "No findings were identified on the external attack surface.",
        }
    counts: Counter[str] = Counter()
    cats: Counter[str] = Counter()
    max_risk = 0.0
    for f in blocks:
        r = f.get("ragnarok", {}) or {}
        sev = str(r.get("severity", "info") or "info").strip().lower()
        if sev == "informational":
            sev = "info"
        if sev not in _EXPOSURE_ORDER:
            sev = "info"
        counts[sev] += 1
        with contextlib.suppress(TypeError, ValueError):
            max_risk = max(max_risk, float(r.get("riskScore") or 0))
        cat = r.get("category")
        if cat:
            cats[str(cat)] += 1
    base = next((s for s in _EXPOSURE_ORDER if counts.get(s, 0) > 0), "info")
    crit_high = counts.get("critical", 0) + counts.get("high", 0)
    level = base
    if crit_high >= 10 or max_risk >= 9.5:
        level = _EXPOSURE_ORDER[max(0, _EXPOSURE_ORDER.index(base) - 1)]
    n_crit = counts.get("critical", 0)
    n_high = counts.get("high", 0)
    if cats:
        top_slug, top_n = sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        top_label = _slug_to_category_label(top_slug) or "the assessed surface"
    else:
        top_label, top_n = "the assessed surface", len(blocks)
    summary = (
        f"This exposure level reflects {n_crit} critical and {n_high} high severity "
        f"findings, with a highest observed risk score of {max_risk:.1f}. "
        f"Findings are most concentrated in {top_label} ({top_n} findings)."
    )
    return {
        "level": level,
        "label": _EXPOSURE_DISPLAY[level],
        "fill": _EXPOSURE_FILL[level],
        "summary": summary,
    }


def weakness_type(finding: Any) -> str:
    """One of exposure | vulnerability | security-misconfiguration.

    F2.5 / MAP-CAT-09 — classify on stable signals only (CWE / category / proven
    exploit), NEVER a free-text ``"exposed"`` substring (which wrongly flipped
    config findings like "Content Security Policy Header Missing" to exposure and
    was unstable across tiers):

    * ``vulnerability`` — a CWE/CVE is attached, the category is VULN, or the
      finding is a proven exploit (``exploit_demonstrated`` / validation confirmed);
    * ``exposure`` — a raw network/identity exposure (category NET or ID) with no
      named weakness;
    * ``security-misconfiguration`` — everything else (TLS/web/DNS/email hardening).
    """
    explicit = str(_field(finding, "weakness_type", "") or "").strip().lower()
    if explicit in (_WTYPE_VULNERABILITY, _WTYPE_EXPOSURE, _WTYPE_MISCONFIG):
        return explicit
    cat = category_code(finding)
    has_cwe = cwe_number(finding) is not None or bool(_field(finding, "cve", None))
    confirmed = (
        bool(_field(finding, "exploit_demonstrated", None))
        or str(_field(finding, "validation_status", "") or _field(finding, "validation", "") or "")
        .strip()
        .lower()
        == "confirmed"
    )
    if has_cwe or cat == "VULN" or confirmed:
        return _WTYPE_VULNERABILITY
    if cat in ("NET", "ID"):
        return _WTYPE_EXPOSURE
    return _WTYPE_MISCONFIG


# Ordered asset/keyword owner overrides, evaluated BEFORE the per-category default
# (F2.6 / FA-M06 / VAL-OWN-27). First match wins. These surface the four owners the
# category default can never reach (Platform / DevOps, Platform / Kubernetes,
# Database / Application Security, Application Security / IT). Patterns are tuned so
# a raw service exposure keeps its category owner: "Kubernetes API Server Exposed"
# stays Network / Infrastructure while "Kubernetes … Anonymous Auth" (a real
# misconfiguration) routes to Platform / Kubernetes.
_OWNER_OVERRIDES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(jenkins|script console|ci/cd|\bci\b pipeline|build server|gitlab runner)", re.I
        ),
        "Platform / DevOps",
    ),
    (
        re.compile(r"(kubernetes|k8s|apiserver).*(anonymous|auth|rbac|privilege|misconfig)", re.I),
        "Platform / Kubernetes",
    ),
    (
        re.compile(r"(object storage|storage bucket|\bbucket\b|\bs3\b)", re.I),
        "Cloud Security / Infrastructure",
    ),
    (
        re.compile(r"(database dump|\bdb dump\b|sql dump|\.sql\b|data(base)? export)", re.I),
        "Database / Application Security",
    ),
    (
        re.compile(
            r"(default (vendor )?credential|default password|hard-?coded credential|admin portal)",
            re.I,
        ),
        "Application Security / IT",
    ),
)


def suggested_owner(finding: Any) -> str:
    """Suggested remediation owner (F2.6).

    Precedence: an explicit ``owner_team`` on the finding → an ordered asset/keyword
    override (``_OWNER_OVERRIDES``) → the per-category default (``_OWNER_BY_CAT``).
    Every finding resolves to a concrete owner, so the owner table never shows an
    "Unassigned" row.
    """
    owner = _field(finding, "owner_team", None)
    if owner and str(owner).strip():
        return str(owner).strip()
    blob = f"{_field(finding, 'title', '') or ''} {_class_blob(finding)}"
    for pattern, team in _OWNER_OVERRIDES:
        if pattern.search(blob):
            return team
    return _OWNER_BY_CAT[category_code(finding)]


# --------------------------------------------------------------------------- #
# Finding-view derivation (F2.1–F2.4). Pure functions that build the target,
# evidence, remediation and text fields a production Finding does NOT store, from
# the fields it DOES (title, proof_of_concept, affected_*, tool, notes) plus the
# remediation KB. The renderers call ONLY these — never bare getattr on fields the
# production model lacks (which is why real scans rendered empty cards).
# --------------------------------------------------------------------------- #
_HOST_RE = re.compile(r"^(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})$", re.I)
# Captures a host/URL/IP from a trailing " — <target>" title qualifier.
_TITLE_HOST_RE = re.compile(
    r"\s[—–-]\s+(https?://[^\s/]+|(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)
# A caveat (not an instruction) must not be shown as a remediation solution.
_CAVEAT_RE = re.compile(
    r"^(evidence is limited|could not|unable to|no evidence|not enough|insufficient|"
    r"this finding (was|is)|requires manual|cannot be confirmed)",
    re.I,
)

_IMPACT_TYPES_BY_CWE: dict[str, list[str]] = {
    "798": ["Unauthorized Access", "Credential Attacks"],
    "306": ["Unauthorized Access"],
    "284": ["Unauthorized Access", "Information Disclosure"],
    "200": ["Information Disclosure"],
    "89": ["Data Exfiltration", "Unauthorized Access"],
    "79": ["Session Hijacking", "Client-Side Attacks"],
}
_IMPACT_TYPES_BY_CAT: dict[str, list[str]] = {
    "network-exposure": ["Unauthorized Access"],
    "web-security": ["Information Disclosure"],
    "transport-security": ["Data-in-Transit Exposure"],
    "email-security": ["Email Spoofing"],
    "dns-domain-security": ["DNS Manipulation"],
    "vulnerability-management": ["Known-Vulnerability Exploitation"],
    "cloud-security": ["Information Disclosure"],
    "identity-exposure": ["Credential Attacks"],
}

_CONFIDENCE_DISPLAY: dict[str, str] = {
    "confirmed": "high",
    "likely": "high",
    "possible": "medium",
    "advisory": "low",
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def _poc(finding: Any) -> dict[str, Any]:
    poc = _field(finding, "proof_of_concept", None)
    return poc if isinstance(poc, dict) else {}


def _as_list_field(finding: Any, name: str) -> list[Any]:
    v = _field(finding, name, None)
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v] if v else []


def _truncate(text: str, limit: int) -> str:
    s = str(text)
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _looks_like_host(value: Any) -> bool:
    """True for a bare hostname or IPv4 (never a label like 'TCP/3389' / 'Web application')."""
    return bool(_HOST_RE.match(str(value or "").strip()))


def _host_from_title(title: Any) -> str | None:
    """Extract a host from a trailing ``— host`` / ``- https://…`` title qualifier."""
    m = _TITLE_HOST_RE.search(str(title or ""))
    if not m:
        return None
    h = m.group(1)
    if h.lower().startswith(("http://", "https://")):
        return urlparse(h).hostname or None
    return h


def finding_target(finding: Any, ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Affected-asset block (F2.2 / VAL-TGT-25).

    host/hostname = the URL netloc host, else ``affected_asset`` when it is a
    hostname, else a ``— host`` title qualifier, else the scan domain. url is set
    only for an http(s) URL; path = the URL path (NEVER the request parameter);
    scheme/port from the URL; protocol 'tcp'; ipAddress from ``ctx['resolvedHosts']``;
    resource = a separate label (e.g. 'TCP/3389'), never a copy of host.
    """
    ctx = ctx or {}
    poc = _poc(finding)
    url_raw = (
        _field(finding, "affected_endpoint", None)
        or poc.get("affected_url")
        or poc.get("url")
        or poc.get("target_url")
        or poc.get("request_url")
    )
    url = str(url_raw).strip() if url_raw else ""
    parsed = urlparse(url) if url else None
    is_http = bool(parsed and parsed.scheme in ("http", "https") and parsed.netloc)

    host = parsed.hostname if is_http else None
    aa = str(_field(finding, "affected_asset", "") or "").strip()
    if not host and _looks_like_host(aa):
        host = aa
    if not host:
        host = _host_from_title(_field(finding, "title", ""))
    if not host:
        dom = ctx.get("domain") or ctx.get("target")
        host = str(dom).strip() if dom else None

    scheme = parsed.scheme if is_http else None
    port = parsed.port if is_http else None
    if is_http and port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    path = None
    if is_http and parsed.path:
        path = parsed.path

    resource = aa if (aa and not _looks_like_host(aa)) else None
    ip = None
    resolved = ctx.get("resolvedHosts") or ctx.get("resolved_hosts") or {}
    if host and isinstance(resolved, dict):
        ip = resolved.get(host)

    return {
        "assetId": None,
        "host": host,
        "hostname": host,
        "ipAddress": ip,
        "port": port,
        "protocol": "tcp" if host else None,
        "scheme": scheme,
        "url": url if is_http else None,
        "path": path,
        "resource": resource,
    }


def _compose_evidence_summary(
    finding: Any, poc: dict[str, Any], *, raw_ok: bool = True
) -> str | None:
    """A sentence built from PoC/evidence fields. NEVER description or observed_impact.

    Tier contract (SEC-REDACT-EVID / F2.3): below the Full Report (``raw_ok`` is
    False) the summary is composed ONLY from parsed, descriptive observation fields
    (``observed_record`` / ``observation`` / ``summary``). The raw request/response
    sentence, the response snippet and tool-output excerpts are deep proof — they are
    withheld so no raw HTTP material reaches the Overview/Continuous customer bytes.
    """
    text: str | None = None
    rec = poc.get("observed_record") or poc.get("record")
    if rec:
        text = f"Observed record: {str(rec).strip()}"
    elif raw_ok and poc.get("request") and poc.get("response"):
        req, resp = poc.get("request"), poc.get("response")
        tool = poc.get("tool") or _field(finding, "tool_name", None)
        sentence = f"{str(req).strip()} returned {str(resp).strip()}"
        text = f"{sentence} ({tool})" if tool else sentence
    else:
        # ``response_snippet`` is a slice of the raw response — Full-Report-only;
        # ``observation`` / ``summary`` are parsed/descriptive and safe at every tier.
        keys = (
            ("response_snippet", "observation", "summary")
            if raw_ok
            else ("observation", "summary")
        )
        for key in keys:
            val = poc.get(key)
            if val:
                text = str(val).strip()
                break
        if text is None and raw_ok:
            excerpt = _field(finding, "tool_output_excerpt", None) or _field(
                finding, "exploit_summary", None
            )
            if excerpt:
                text = str(excerpt).strip()
    if not text:
        return None
    # SEC-REDACT-EVID — scrub any secret from the COMPOSED string itself, idempotently.
    # The projection redact set already scrubs the string PoC keys this reads, but this
    # closes the residual gap for a non-string / dict PoC value (which the projection
    # skips and we stringify here) and for any direct, non-projected call of the mapper.
    # Lazy import keeps ``ragnarok_mapping`` free of a renderer import cycle.
    from src.reports.renderers._redact import redact_evidence_text

    return _truncate(redact_evidence_text(text) or text, 300)


def finding_evidence(
    finding: Any, ctx: dict[str, Any] | None = None, *, raw_ok: bool = True
) -> dict[str, Any]:
    """Evidence block (F2.3 / REAL-RR-02 / VAL-MAP-11).

    summary is composed from PoC/evidence fields only (never the impact statement or
    the description); matchedAt = PoC url/host; extractedResults = [observed_record];
    assessmentMethod = the detecting tool(s). Raw HTTP is added by the renderer
    (Valhalla-only, redacted). ``raw_ok`` gates the raw-derived summary branches so
    only the Full Report composes the summary from raw request/response material.
    """
    poc = _poc(finding)
    matched_at = (
        poc.get("url")
        or poc.get("affected_url")
        or poc.get("request_url")
        or _field(finding, "affected_endpoint", None)
    )
    if not matched_at:
        tgt = finding_target(finding, ctx)
        matched_at = tgt.get("url") or tgt.get("host")

    extracted: list[str] = []
    rec = poc.get("observed_record") or poc.get("record")
    if rec:
        extracted = [str(rec)]

    methods: list[str] = []
    tool = _field(finding, "tool_name", None)
    prov = _field(finding, "provenance", None)
    if isinstance(prov, dict):
        tool = tool or prov.get("source_tool")
    for candidate in (tool, poc.get("tool")):
        if candidate and str(candidate) not in methods:
            methods.append(str(candidate))
    for ref in _as_list_field(finding, "evidence_refs"):
        s = str(ref)
        if s.lower().startswith("tool:"):
            v = s.split(":", 1)[1].strip()
            if v and v not in methods:
                methods.append(v)

    return {
        "summary": _compose_evidence_summary(finding, poc, raw_ok=raw_ok),
        "matcher": _field(finding, "title", None),
        "matchedAt": matched_at,
        "parameter": poc.get("parameter") or _field(finding, "affected_parameter", None),
        "extractedResults": extracted,
        "assessmentMethod": methods,
    }


def _split_verify(text: str) -> tuple[str, str | None]:
    """Split a trailing ``Verify with: …`` clause out of an instruction."""
    m = re.search(r"\bverify with:\s*", text, re.I)
    if m:
        solution = text[: m.start()].strip().rstrip(".")
        return (solution + "." if solution else solution), (text[m.end() :].strip() or None)
    return text, None


def finding_remediation(
    finding: Any,
    ctx: dict[str, Any] | None = None,  # noqa: ARG001 — reserved for matrix context
) -> dict[str, Any]:
    """Remediation block (F2.1 / TIER-ALL-01 / REAL-RR-01 / REAL-ASG-07).

    Returns ``{solution, steps, validation, references, matched}``. Source order for
    the solution: the finding's own ``recommendation`` → an instruction-like
    ``applicability_notes`` (a caveat is rejected) → a PoC remediation/mitigation →
    the deterministic KB recipe. steps and the base validation come from the KB (the
    DMARC-gets-CSP regression is fixed in :mod:`remediation_kb`); the caller gates
    steps to Valhalla and the solution paragraph to Asgard+. ``matched`` is False on
    a KB miss (caller logs ``report_remediation_kb_miss``).
    """
    cwe = _field(finding, "cwe", None)
    title = _field(finding, "title", None)
    entry, matched = remediation_kb.lookup(title, cwe=cwe, category=category_slug(finding))
    kb_solution = entry.solution if entry else None
    kb_steps = list(entry.steps) if entry else []
    kb_validation = entry.validation if entry else None
    references: list[dict[str, str]] = (
        [{"title": t, "url": u} for t, u in entry.references] if entry else []
    )

    solution: str | None = None
    validation: str | None = None
    rec = _field(finding, "recommendation", None)
    notes = _field(finding, "applicability_notes", None)
    poc_rem = _poc(finding).get("remediation") or _poc(finding).get("mitigation")
    if rec and str(rec).strip():
        solution = str(rec).strip()
    elif notes and str(notes).strip() and not _CAVEAT_RE.match(str(notes).strip()):
        solution, validation = _split_verify(str(notes).strip())
    elif poc_rem:
        if isinstance(poc_rem, list):
            solution = " ".join(str(x) for x in poc_rem if x).strip() or None
        else:
            solution = str(poc_rem).strip() or None
    if not solution:
        solution = kb_solution

    if not validation:
        ac = _field(finding, "acceptance_criteria", None)
        validation = str(ac).strip() if ac and str(ac).strip() else kb_validation

    n = cwe_number(finding)
    if n:
        references.append(
            {"title": f"CWE-{n}", "url": f"https://cwe.mitre.org/data/definitions/{n}.html"}
        )
    owasp = _field(finding, "owasp_category", None)
    if owasp:
        references.append({"title": f"OWASP {owasp}", "url": "https://owasp.org/Top10/"})

    return {
        "solution": solution,
        "steps": kb_steps,
        "validation": validation,
        "references": references,
        "matched": matched,
    }


def impact_types(finding: Any) -> list[str]:
    """Short impact labels from the CWE, else the category (F2.4 / MAP-SEM-11)."""
    n = cwe_number(finding)
    if n and n in _IMPACT_TYPES_BY_CWE:
        return list(_IMPACT_TYPES_BY_CWE[n])
    return list(_IMPACT_TYPES_BY_CAT.get(category_slug(finding), []))


def display_confidence(finding: Any) -> str:
    """Confidence as high | medium | low, capped at medium when evidence is candidate."""
    raw = str(_field(finding, "confidence", "") or "").strip().lower()
    level = _CONFIDENCE_DISPLAY.get(raw, "medium")
    classification = str(_field(finding, "evidence_classification", "") or "").strip().lower()
    if classification == "candidate" and level == "high":
        level = "medium"
    return level


def short_summary(finding: Any) -> str | None:
    """A one-line statement from the first sentence of the description (F2.4)."""
    desc = str(_field(finding, "description", "") or "").strip()
    if not desc:
        return None
    first = re.split(r"(?<=[.!?])\s", desc, maxsplit=1)[0].strip()
    return _truncate(first, 200)


def priority_rationale(finding: Any) -> str:
    """Deterministic priority sentence from severity + risk (never the impact text)."""
    sev = str(_field(finding, "severity", "") or "").strip().lower()
    label = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "informational",
        "informational": "informational",
    }.get(sev, sev or "informational")
    return f"Prioritised as {label} severity (risk score {risk_score(finding):.1f})."


def _finding_as_framework_input(finding: Any) -> dict[str, Any]:
    """map_finding_frameworks expects a dict with cwe / vuln_type / category.

    The category falls back to the classifier so a finding that never had the
    slug stamped onto it (direct callers, legacy rows) still resolves past the
    generic default control set.
    """
    return {
        "cwe": _field(finding, "cwe", None),
        "vuln_type": _field(finding, "vuln_type", None) or _field(finding, "weakness_type", None),
        "category": _field(finding, "category", None) or category_slug(finding),
    }


def _grouped_controls(controls: Any) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {"iso27001": [], "soc2": []}
    for ctrl in controls or []:
        if not isinstance(ctrl, dict):
            continue
        fw = str(ctrl.get("framework", "")).strip().lower()
        if not fw:
            continue
        out.setdefault(fw, [])
        out[fw].append(
            {
                "id": str(ctrl.get("control_id", "") or ""),
                "name": str(ctrl.get("control_name", "") or ""),
            }
        )
    return out


def framework_mappings(finding: Any) -> dict[str, list[dict[str, str]]]:
    """Group control mappings into ``{iso27001:[{id,name}], soc2:[{id,name}]}``.

    F2.7 — an explicit ``Finding.compliance`` list (already-resolved controls) is
    preferred verbatim; otherwise the controls are resolved from CWE/vuln_type/
    category. The generic default is skipped for info-level observations so a pure
    informational finding never carries a compliance control row it did not earn.
    """
    explicit = _field(finding, "compliance", None)
    if isinstance(explicit, list) and explicit:
        return _grouped_controls(explicit)
    sev = str(_field(finding, "severity", "") or "").strip().lower()
    skip_default = sev in ("info", "informational")
    controls = map_finding_frameworks(
        _finding_as_framework_input(finding), skip_default=skip_default
    )
    return _grouped_controls(controls)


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
    "assign_weakness_ids",
    "risk_score",
    "exposure_level",
    "weakness_type",
    "suggested_owner",
    "finding_target",
    "finding_evidence",
    "finding_remediation",
    "impact_types",
    "display_confidence",
    "short_summary",
    "priority_rationale",
    "framework_mappings",
    "top_level_frameworks",
    "cwe_number",
]
