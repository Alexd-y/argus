"""Trivy supply-chain layer — S1 (Top-10 security integration).

Adds the SBOM / CVE / misconfig / secret / license surface that ARGUS lacked
natively, on top of the existing Trivy integration
(``src/recon/trivy_recon_manifest_scan.py``). Everything here is **pure and
fail-soft**: argv builders return ``list[str]`` (never a shell string, per the
``sandbox_tool_runner`` contract), the normalizer never raises, and SBOM storage
reuses the existing checksummed ``raw_artifact_sink`` evidence pattern (so no new
``supply_chain_artifacts`` table is required — the prompt's own fallback).

Evidence-tier mapping (prompt S1, honouring the ARGUS provability priority):

====================  =======================  ====================
Trivy finding class   ARGUS FindingCategory    EvidenceTier
====================  =======================  ====================
secret                SECRET_LEAK              CONFIRMED  (rule+path match artifact)
vuln (CVE)            SUPPLY_CHAIN             SUSPECTED  (no runtime PoC)
misconfig / IaC       MISCONFIG                SUSPECTED
license               INFO                     INFORMATIONAL (not a vulnerability)
====================  =======================  ====================

The tier is assigned here as a caller-side per-class decision: the evidence
arbiter (``evidence_arbiter.adjudicate``) reserves ``vuln_class`` for a future
signed per-class policy but does not yet implement it. We never claim higher
than CONFIRMED, and only ``secret`` reaches CONFIRMED because Trivy ships the
concrete rule + file + line artifact for it.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from src.findings.severity import SeverityBand, normalize_severity
from src.pipeline.contracts.finding_dto import EvidenceTier, FindingCategory

logger = logging.getLogger(__name__)

#: Full scanner set the S1 prompt asks for (vs the legacy ``vuln``-only path).
DEFAULT_SCANNERS: tuple[str, ...] = ("vuln", "secret", "misconfig", "license")

#: Trivy result class -> ARGUS evidence tier. secret alone reaches CONFIRMED
#: because Trivy emits a concrete rule+path+line match artifact for it.
_CLASS_TO_TIER: dict[str, EvidenceTier] = {
    "secret": EvidenceTier.CONFIRMED,
    "vuln": EvidenceTier.SUSPECTED,
    "misconfig": EvidenceTier.SUSPECTED,
    "license": EvidenceTier.INFORMATIONAL,
}

#: Trivy result class -> ARGUS finding category.
_CLASS_TO_CATEGORY: dict[str, FindingCategory] = {
    "secret": FindingCategory.SECRET_LEAK,
    "vuln": FindingCategory.SUPPLY_CHAIN,
    "misconfig": FindingCategory.MISCONFIG,
    "license": FindingCategory.INFO,
}

_ALLOWED_SCANNERS = frozenset({"vuln", "secret", "misconfig", "license", "config"})


def classify_trivy_class(kind: str) -> EvidenceTier:
    """Map a Trivy finding class to an ARGUS :class:`EvidenceTier` (fail-soft)."""
    return _CLASS_TO_TIER.get((kind or "").strip().lower(), EvidenceTier.INFORMATIONAL)


def category_for_trivy_class(kind: str) -> FindingCategory:
    """Map a Trivy finding class to an ARGUS :class:`FindingCategory` (fail-soft)."""
    return _CLASS_TO_CATEGORY.get((kind or "").strip().lower(), FindingCategory.OTHER)


# ---------------------------------------------------------------------------
# argv builders (list form only — never a shell string)
# ---------------------------------------------------------------------------

def _clean_scanners(scanners: Sequence[str] | None) -> list[str]:
    if not scanners:
        return list(DEFAULT_SCANNERS)
    picked = [s.strip().lower() for s in scanners if (s or "").strip().lower() in _ALLOWED_SCANNERS]
    return picked or list(DEFAULT_SCANNERS)


def build_trivy_fs_argv(
    scope_path: str,
    *,
    scanners: Sequence[str] | None = None,
    severity: str | None = None,
    ignore_unfixed: bool = False,
    quiet: bool = True,
) -> list[str]:
    """Build the argv for ``trivy fs`` with the full scanner set.

    Mirrors the prompt's
    ``trivy fs --scanners vuln,secret,misconfig,license --format json --quiet <scope>``.
    """
    argv = [
        "trivy",
        "fs",
        "--scanners",
        ",".join(_clean_scanners(scanners)),
        "--format",
        "json",
    ]
    if quiet:
        argv.append("--quiet")
    if severity:
        argv.extend(["--severity", severity])
    if ignore_unfixed:
        argv.append("--ignore-unfixed")
    argv.append((scope_path or ".").strip() or ".")
    return argv


def build_trivy_sbom_argv(scope: str, *, is_image: bool = False, quiet: bool = True) -> list[str]:
    """Build the argv for a CycloneDX SBOM export.

    ``trivy image --format cyclonedx --quiet <image_ref>`` (is_image=True) or
    ``trivy fs --format cyclonedx --quiet <path>`` (filesystem scope).
    """
    subcmd = "image" if is_image else "fs"
    argv = ["trivy", subcmd, "--format", "cyclonedx"]
    if quiet:
        argv.append("--quiet")
    argv.append((scope or ".").strip() or ".")
    return argv


# ---------------------------------------------------------------------------
# normalization: Trivy JSON -> ARGUS finding rows (with evidence_tier)
# ---------------------------------------------------------------------------

def _redact_secret_match(value: Any) -> str:
    """Never store a raw secret body. Keep only a length-tagged mask."""
    text = str(value or "")
    n = len(text)
    if n == 0:
        return ""
    if n <= 8:
        return "*" * n
    return f"{text[0]}***{text[-1]} (len={n})"


def _row(
    *,
    kind: str,
    value: str,
    title: str,
    severity_raw: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    band: SeverityBand = normalize_severity(severity_raw or "unknown")
    tier = classify_trivy_class(kind)
    category = category_for_trivy_class(kind)
    return {
        "source_tool": "trivy",
        "trivy_class": kind,
        "category": category.value,
        "value": value[:400],
        "title": title[:300],
        "severity": band.value,
        "evidence_tier": int(tier),
        "evidence_tier_label": tier.name,
        "data": data,
    }


def normalize_trivy_report(trivy_json: dict[str, Any], *, scope: str = "") -> list[dict[str, Any]]:
    """Normalize a full Trivy JSON report into ARGUS finding rows.

    Handles ``Vulnerabilities`` (CVE → SUSPECTED / supply_chain),
    ``Secrets`` (→ CONFIRMED / secret_leak, redacted), ``Misconfigurations``
    (→ SUSPECTED / misconfig) and ``Licenses`` (→ INFORMATIONAL / info).
    Fail-soft: malformed input returns ``[]`` and never raises.
    """
    out: list[dict[str, Any]] = []
    if not isinstance(trivy_json, dict):
        return out
    results = trivy_json.get("Results")
    if not isinstance(results, list):
        return out

    for result in results:
        if not isinstance(result, dict):
            continue
        target_name = str(result.get("Target") or scope or "").strip()

        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("VulnerabilityID") or vuln.get("ID") or "unknown").strip()
            pkg = str(vuln.get("PkgName") or vuln.get("PackageName") or "").strip()
            out.append(
                _row(
                    kind="vuln",
                    value=f"{target_name}:{pkg}:{vid}",
                    title=str(vuln.get("Title") or f"{pkg} — {vid}").strip() or vid,
                    severity_raw=str(vuln.get("Severity") or "UNKNOWN"),
                    data={
                        "vulnerability_id": vid,
                        "package": pkg,
                        "installed_version": vuln.get("InstalledVersion"),
                        "fixed_version": vuln.get("FixedVersion"),
                        "target": target_name,
                        "cwe": (vuln.get("CweIDs") or [None])[0]
                        if isinstance(vuln.get("CweIDs"), list)
                        else vuln.get("CweIDs"),
                    },
                )
            )

        for secret in result.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            rule = str(secret.get("RuleID") or secret.get("Category") or "secret").strip()
            start = secret.get("StartLine")
            out.append(
                _row(
                    kind="secret",
                    value=f"{target_name}:{rule}:{start}",
                    title=str(secret.get("Title") or rule).strip() or rule,
                    severity_raw=str(secret.get("Severity") or "CRITICAL"),
                    data={
                        "rule_id": rule,
                        "category": secret.get("Category"),
                        "target": target_name,
                        "start_line": start,
                        "end_line": secret.get("EndLine"),
                        "match": _redact_secret_match(secret.get("Match")),
                    },
                )
            )

        for mis in result.get("Misconfigurations") or []:
            if not isinstance(mis, dict):
                continue
            mid = str(mis.get("ID") or mis.get("AVDID") or "misconfig").strip()
            # Only report actual failures, not passed/skipped checks.
            if str(mis.get("Status") or "FAIL").upper() not in {"FAIL", "", "EXCEPTION"}:
                continue
            out.append(
                _row(
                    kind="misconfig",
                    value=f"{target_name}:{mid}",
                    title=str(mis.get("Title") or mid).strip() or mid,
                    severity_raw=str(mis.get("Severity") or "MEDIUM"),
                    data={
                        "id": mid,
                        "avd_id": mis.get("AVDID"),
                        "description": str(mis.get("Description") or "")[:500],
                        "resolution": str(mis.get("Resolution") or "")[:500],
                        "target": target_name,
                    },
                )
            )

        for lic in result.get("Licenses") or []:
            if not isinstance(lic, dict):
                continue
            name = str(lic.get("Name") or lic.get("License") or "unknown").strip()
            pkg = str(lic.get("PkgName") or lic.get("FilePath") or "").strip()
            out.append(
                _row(
                    kind="license",
                    value=f"{target_name}:{pkg}:{name}",
                    title=f"License: {name}",
                    severity_raw=str(lic.get("Severity") or "UNKNOWN"),
                    data={
                        "license": name,
                        "package": pkg,
                        "category": lic.get("Category"),
                        "target": target_name,
                    },
                )
            )

    return out


# ---------------------------------------------------------------------------
# SBOM artifact storage (reuses the existing checksummed evidence sink)
# ---------------------------------------------------------------------------

def store_sbom_artifact(
    sbom_bytes: bytes,
    *,
    tenant_id: str,
    scan_id: str,
) -> str | None:
    """Persist a CycloneDX SBOM as a checksummed raw evidence artifact.

    Returns the MinIO object key, or ``None`` if storage is unavailable
    (fail-soft — callers must treat ``None`` as "not stored").
    """
    if not sbom_bytes:
        return None
    try:
        from src.recon.raw_artifact_sink import sink_raw_bytes

        return sink_raw_bytes(
            tenant_id=tenant_id,
            scan_id=scan_id,
            phase="recon",
            artifact_type="recon_sbom_cyclonedx",
            ext="json",
            data=sbom_bytes,
            content_type="application/vnd.cyclonedx+json",
        )
    except Exception:  # pragma: no cover - storage transport failures are fail-soft
        logger.warning(
            "trivy_sbom_sink_failed",
            extra={"event": "trivy_sbom_sink_failed", "scan_id": scan_id},
        )
        return None
