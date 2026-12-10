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


def _finding_as_framework_input(finding: Any) -> dict[str, Any]:
    """map_finding_frameworks expects a dict with cwe / vuln_type."""
    return {
        "cwe": _field(finding, "cwe", None),
        "vuln_type": _field(finding, "vuln_type", None) or _field(finding, "weakness_type", None),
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
    "assign_weakness_ids",
    "risk_score",
    "weakness_type",
    "suggested_owner",
    "framework_mappings",
    "top_level_frameworks",
    "cwe_number",
]
