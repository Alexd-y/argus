"""CycloneDX 1.5 BOM generator — S2 (Top-10 security integration).

Renders a :class:`ReportData` as a CycloneDX v1.5 JSON BOM: ``components``
(from detected technologies / an optional merged SBOM) plus ``vulnerabilities``
(from ARGUS findings). Pairs with the existing SARIF generator so a
``ReportBundle`` can serve both machine-readable formats that CI clients and the
S5 reconciliation step consume.

Spec: https://cyclonedx.org/docs/1.5/json/

Design mirrors ``sarif_generator`` deliberately: a pure, I/O-free
``build_cyclonedx_payload(data) -> dict`` and a thin ``generate_cyclonedx`` byte
wrapper, with deterministic key ordering so repeat runs are byte-identical.

Security: never embeds raw PoC bodies, cookies, or evidence file paths —
only normalised/redacted description text and structured scalar metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Final

from src.api.schemas import Finding
from src.findings.severity import SeverityBand, normalize_severity
from src.reports.generators import ReportData

CYCLONEDX_BOM_FORMAT: Final[str] = "CycloneDX"
CYCLONEDX_SPEC_VERSION: Final[str] = "1.5"
ARGUS_VENDOR: Final[str] = "Svalbard Security Inc."
ARGUS_TOOL_NAME: Final[str] = "ARGUS"

# SeverityBand -> CycloneDX rating severity enum (critical|high|medium|low|info|none|unknown).
_SEVERITY_TO_CDX: Final[dict[str, str]] = {
    SeverityBand.CRITICAL: "critical",
    SeverityBand.HIGH: "high",
    SeverityBand.MEDIUM: "medium",
    SeverityBand.LOW: "low",
    SeverityBand.INFORMATIONAL: "info",
    SeverityBand.UNKNOWN: "unknown",
}

_SEVERITY_RANK: Final[dict[str, int]] = {
    SeverityBand.CRITICAL: 0,
    SeverityBand.HIGH: 1,
    SeverityBand.MEDIUM: 2,
    SeverityBand.LOW: 3,
    SeverityBand.INFORMATIONAL: 4,
    SeverityBand.UNKNOWN: 5,
}

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_MAX_DESCRIPTION_LEN: Final[int] = 8192


def _severity_cdx(sev: str | None) -> str:
    return _SEVERITY_TO_CDX[normalize_severity(sev)]


def _severity_rank(sev: str | None) -> int:
    return _SEVERITY_RANK[normalize_severity(sev)]


def _truncate(value: str | None, limit: int) -> str:
    if not value:
        return ""
    s = str(value)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _cwe_int(raw: str | None) -> int | None:
    if not raw:
        return None
    s = str(raw).strip().upper().removeprefix("CWE-")
    return int(s) if s.isdigit() else None


def _finding_priority_key(f: Finding) -> tuple[int, float, str, str]:
    cvss = -float(f.cvss) if f.cvss is not None else 0.0
    return (_severity_rank(f.severity), cvss, (f.title or "").lower(), f.cwe or "")


def _vuln_fingerprint(f: Finding, target: str | None) -> str:
    key = "|".join(
        [
            (target or "").strip().lower(),
            (f.severity or "").lower().strip(),
            (f.title or "").strip().lower(),
            (f.cwe or "").strip().upper(),
            f"{float(f.cvss):.1f}" if f.cvss is not None else "",
        ]
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _vuln_id(f: Finding) -> str:
    """Prefer an embedded CVE id, else the finding id, else a stable hash."""
    for source in (f.title, f.description):
        if source:
            m = _CVE_RE.search(str(source))
            if m:
                return m.group(0).upper()
    fid = getattr(f, "finding_id", None)
    if fid:
        return str(fid)
    return f"ARGUS-{_vuln_fingerprint(f, None)}"


def _build_vulnerability(f: Finding, *, target: str | None, affects_ref: str) -> dict[str, Any]:
    ratings: list[dict[str, Any]] = []
    rating: dict[str, Any] = {"severity": _severity_cdx(f.severity)}
    if f.cvss is not None:
        rating["method"] = "CVSSv3"
        rating["score"] = float(f.cvss)
        vector = getattr(f, "cvss_vector", None)
        if vector:
            rating["vector"] = _truncate(vector, 256)
    ratings.append(rating)

    vuln: dict[str, Any] = {
        "bom-ref": f"vuln-{_vuln_fingerprint(f, target)}",
        "id": _vuln_id(f),
        "source": {"name": ARGUS_TOOL_NAME},
        "ratings": ratings,
        "affects": [{"ref": affects_ref}],
    }
    cwe = _cwe_int(f.cwe)
    if cwe is not None:
        vuln["cwes"] = [cwe]
    description = (f.description or f.title or "").strip()
    if description:
        vuln["description"] = _truncate(description, _MAX_DESCRIPTION_LEN)
    props: list[dict[str, str]] = []
    owasp = getattr(f, "owasp_category", None)
    if owasp:
        props.append({"name": "argus:owasp_category", "value": str(owasp)})
    confidence = getattr(f, "confidence", None)
    if confidence:
        props.append({"name": "argus:confidence", "value": str(confidence)})
    if props:
        vuln["properties"] = props
    return vuln


def _target_ref(target: str | None) -> str:
    t = (target or "application").strip() or "application"
    return f"app-{hashlib.sha256(t.encode('utf-8')).hexdigest()[:12]}"


def build_cyclonedx_payload(data: ReportData) -> dict[str, Any]:
    """Build a CycloneDX v1.5 dict from ``data`` (no I/O, no JSON encoding)."""
    target = (data.target or "").strip()
    app_ref = _target_ref(target)

    metadata: dict[str, Any] = {
        "tools": [{"vendor": ARGUS_VENDOR, "name": ARGUS_TOOL_NAME}],
        "component": {
            "type": "application",
            "bom-ref": app_ref,
            "name": target or "scan-target",
        },
    }
    created_at = getattr(data, "created_at", None)
    if created_at:
        # Deterministic: use the report's own timestamp, never wall-clock now().
        metadata["timestamp"] = str(created_at)

    # Components: one library per detected technology (dedup + sorted).
    components: list[dict[str, Any]] = []
    for tech in sorted({str(t).strip() for t in (data.technologies or []) if str(t).strip()}):
        components.append(
            {
                "type": "library",
                "bom-ref": f"tech-{hashlib.sha256(tech.encode('utf-8')).hexdigest()[:12]}",
                "name": tech,
            }
        )

    findings_sorted = sorted(data.findings or [], key=_finding_priority_key)
    vulnerabilities = [
        _build_vulnerability(f, target=target, affects_ref=app_ref) for f in findings_sorted
    ]

    payload: dict[str, Any] = {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": metadata,
    }
    if components:
        payload["components"] = components
    if vulnerabilities:
        payload["vulnerabilities"] = vulnerabilities
    return payload


def merge_sbom(payload: dict[str, Any], sbom: dict[str, Any]) -> dict[str, Any]:
    """Merge components from an external CycloneDX SBOM (e.g. Trivy S1) into ``payload``.

    Dedupes components by ``bom-ref`` (falling back to ``purl``/``name``). The
    prompt's intent: pass through / merge Trivy's CycloneDX rather than
    regenerate it. Fail-soft: a malformed ``sbom`` leaves ``payload`` unchanged.
    """
    if not isinstance(sbom, dict):
        return payload
    incoming = sbom.get("components")
    if not isinstance(incoming, list):
        return payload
    existing = payload.setdefault("components", [])
    seen = {
        c.get("bom-ref") or c.get("purl") or c.get("name")
        for c in existing
        if isinstance(c, dict)
    }
    for comp in incoming:
        if not isinstance(comp, dict):
            continue
        key = comp.get("bom-ref") or comp.get("purl") or comp.get("name")
        if key in seen:
            continue
        seen.add(key)
        existing.append(comp)
    return payload


def _ordered(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _ordered(obj[k]) for k in sorted(obj.keys())}
    if isinstance(obj, list):
        return [_ordered(x) for x in obj]
    return obj


def generate_cyclonedx(data: ReportData, *, sbom: dict[str, Any] | None = None) -> bytes:
    """Render ``data`` as a UTF-8 CycloneDX v1.5 JSON byte stream.

    When ``sbom`` (an external CycloneDX dict, e.g. the Trivy S1 SBOM) is
    provided, its components are merged in rather than regenerated.
    """
    payload = build_cyclonedx_payload(data)
    if sbom:
        payload = merge_sbom(payload, sbom)
    ordered = _ordered(payload)
    return json.dumps(ordered, ensure_ascii=False, indent=2).encode("utf-8")
