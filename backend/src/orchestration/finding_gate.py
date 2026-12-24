"""Evidence gating and deduplication for pipeline findings (Block 1.2 / 1.3).

The vuln_analysis phase aggregates findings from many producers (active-scan
tool parsers, LLM agents, SAST, fuzzing). Historically this produced two
classes of report noise observed on real scans:

* ``unknown finding`` / fingerprint-only records with empty
  ``evidence`` / ``poc`` / ``tool_output`` (e.g. WhatWeb plugin hits with no
  specific vulnerability). These are *coverage* signals, not vulnerabilities,
  and must not be emitted as findings.
* Exact duplicates (two identical TLS_PROBE records, two identical
  rate-limiting records) that inflate the finding count.

This module centralizes both concerns so the fix applies to every producer:

* :class:`EvidenceQuality` — unified none/weak/moderate/strong scale.
* :func:`evidence_quality_of` — derive quality from a finding dict.
* :func:`gate_findings` — drop evidence-less placeholder findings.
* :func:`dedupe_findings` — collapse duplicates by a stable ``finding_key``,
  recording ``occurrences`` and merged evidence.
* :func:`gate_and_dedupe_findings` — the composed entry point used by the
  vuln_analysis handler.

The gate is a correctness fix, not a behavior removal, but per the "never
remove behavior silently" rule it is guarded by
``settings.finding_evidence_gate_enabled`` (default ``True``) and every drop /
merge is logged with structured context so it can be audited or disabled.
"""

from __future__ import annotations

import hashlib
import logging
import re
from enum import IntEnum
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)


class EvidenceQuality(IntEnum):
    """Unified evidence-quality scale for findings.

    Ordered so ``a >= b`` comparisons work (STRONG is the highest bar).

    Axis note (R-5.1.3): this enum is used by :func:`evidence_quality_of` to
    *score a raw finding dict* (input scoring) — a different operation from
    deriving a quality from the canonical ``EvidenceTier``. The tier->quality
    derivation is the single source of truth in
    :func:`src.pipeline.contracts.evidence_scales.evidence_quality_for_tier`;
    the string names (none/weak/moderate/strong) come from the shared
    :data:`~src.pipeline.contracts.evidence_scales.EvidenceQualityName` alias.
    """

    NONE = 0
    WEAK = 1
    MODERATE = 2
    STRONG = 3


# Placeholder / non-informative titles that, on their own, never constitute a
# vulnerability. Matched case-insensitively against the normalized title.
_PLACEHOLDER_TITLES: frozenset[str] = frozenset(
    {
        "unknown finding",
        "unknown",
        "unknown vulnerability",
        "untitled",
        "n/a",
        "none",
        "finding",
        "test",
        "placeholder",
    }
)

# Titles that are pure fingerprint/coverage signals (a tool ran and matched)
# but carry no specific vulnerability. Matched as a prefix on the normalized,
# URL-stripped title.
_COVERAGE_TITLE_PREFIXES: tuple[str, ...] = (
    "whatweb_plugin",
    "whatweb plugin",
    "unknown finding",
)

_MIN_MEANINGFUL_DESC = 15

# Strip a trailing " — <url/target>" or " on <target>" qualifier so duplicate
# records that differ only by their rendered target collapse together.
_TITLE_SUFFIX_RE = re.compile(r"\s+(?:—|-|on|for|at)\s+https?://\S+.*$", re.IGNORECASE)

# LLM meta-commentary titles ABOUT missing/insufficient evidence — never real
# findings; drop regardless of description (they slip past the placeholder set).
_META_NOISE_RE = re.compile(
    r"insufficient evidence|unknown finding|cannot be (?:characteriz|validat)|"
    r"no actionable|informational finding.*insufficient|unsubstantiated|"
    r"without (?:sufficient|specific) (?:detail|evidence)|unclassified observation",
    re.IGNORECASE,
)

#: Severity ordering shared by dedup survivor selection and evidence folding.
_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Narrow semantic classes for noisy check families so paraphrased duplicates
# (differently-worded titles for the same host-level issue) collapse into one.
_SEMANTIC_CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rate_limit", re.compile(r"rate.?limit|http\s*429|brute.?force", re.IGNORECASE)),
    (
        "security_headers",
        re.compile(
            r"security (?:http )?(?:response )?header|missing.*header|"
            r"content-security-policy|\bhsts\b|x-frame-options|x-content-type",
            re.IGNORECASE,
        ),
    ),
    # Technology fingerprint / coverage signal (WhatWeb + LLM paraphrases):
    # collapse "Technology fingerprint (WhatWeb)" and "Technology fingerprinting
    # reveals web server ..." into one record per host.
    (
        "tech_fingerprint",
        re.compile(r"whatweb|technology fingerprint|fingerprinting", re.IGNORECASE),
    ),
    # TLS/SSL configuration family. The "/" in "TLS/SSL" broke the old literal
    # "tls configuration", so paraphrases ("TLS/SSL configuration observation",
    # "... weakness", spanning CWE-326 and CWE-310) never collapsed and inflated
    # the medium/info buckets. Match tls/ssl followed by a config/weakness token.
    (
        "tls_probe",
        re.compile(
            r"tls[_\s]?probe|weak\s*cipher|"
            r"(?:tls|ssl)[\s/].{0,12}(?:config|weak|observation|cipher|certificate|protocol)",
            re.IGNORECASE,
        ),
    ),
    # LinkFinder "line finding" family: many paraphrases of the same JS/HTTP
    # line-extraction signal ("Line findings in HTTP response", "HTTP response
    # line findings may expose internal paths ...").
    ("line_finding", re.compile(r"line finding", re.IGNORECASE)),
)


def _s(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _semantic_class(finding: dict[str, Any]) -> str | None:
    """Return a coarse class for noisy check families, else None.

    Only the narrow families below collapse across paraphrased titles; every
    other finding keeps its precise title-based dedup key.
    """
    blob = " ".join(_s(finding.get(k)) for k in ("title", "vuln_type", "source_tool")).lower()
    for name, rx in _SEMANTIC_CLASSES:
        if rx.search(blob):
            return name
    return None


def _normalize_title(title: Any) -> str:
    raw = _s(title).lower()
    if not raw:
        return ""
    stripped = _TITLE_SUFFIX_RE.sub("", raw).strip()
    return stripped or raw


def _has_proof_of_concept(finding: dict[str, Any]) -> bool:
    poc = finding.get("proof_of_concept")
    if isinstance(poc, dict):
        return any(
            _s(poc.get(k))
            for k in (
                "curl_command",
                "javascript_code",
                "raw_request",
                "raw_response",
                "payload",
                "url",
            )
        )
    return bool(_s(poc))


def _has_evidence(finding: dict[str, Any]) -> bool:
    return bool(
        _s(finding.get("evidence"))
        or _s(finding.get("tool_output"))
        or finding.get("screenshot_urls")
        or finding.get("evidence_refs")
    )


def evidence_quality_of(finding: dict[str, Any]) -> EvidenceQuality:
    """Derive the :class:`EvidenceQuality` of a finding dict.

    Rules (highest wins):

    * STRONG  — a working payload / PoC with request+response or curl, or an
      explicit ``payload_successful`` flag.
    * MODERATE — a proof_of_concept object or tool evidence is attached.
    * WEAK    — a meaningful (>= 15 char) description from an identified
      source tool, but no attached PoC/evidence.
    * NONE    — placeholder title or nothing evidence-bearing at all.
    """
    if not isinstance(finding, dict):
        return EvidenceQuality.NONE

    title_norm = _normalize_title(finding.get("title"))
    if title_norm in _PLACEHOLDER_TITLES:
        return EvidenceQuality.NONE
    # LLM meta-commentary about missing evidence is never a real finding.
    if _META_NOISE_RE.search(_s(finding.get("title"))):
        return EvidenceQuality.NONE
    # Fingerprint/coverage signal (e.g. WhatWeb plugin hit): only real evidence
    # keeps it as a finding; otherwise it is coverage, not a vulnerability.
    if any(title_norm.startswith(p) for p in _COVERAGE_TITLE_PREFIXES) and not (
        _has_proof_of_concept(finding) or _has_evidence(finding)
    ):
        return EvidenceQuality.NONE

    has_poc = _has_proof_of_concept(finding)
    has_evidence = _has_evidence(finding)
    payload_ok = bool(finding.get("payload_successful"))
    description = _s(finding.get("description"))
    source_tool = _s(finding.get("source_tool")) or _s(finding.get("source"))

    if payload_ok:
        return EvidenceQuality.STRONG
    if has_poc and has_evidence:
        return EvidenceQuality.STRONG
    if has_poc or has_evidence:
        return EvidenceQuality.MODERATE
    if len(description) >= _MIN_MEANINGFUL_DESC and source_tool:
        return EvidenceQuality.WEAK
    if len(description) >= _MIN_MEANINGFUL_DESC:
        return EvidenceQuality.WEAK
    return EvidenceQuality.NONE


def _host_of(target: str) -> str:
    """Extract a bare hostname from a URL/host string for dedup grouping.

    ``https://alleksy.com/path`` → ``alleksy.com`` and ``alleksy.com:443`` →
    ``alleksy.com``. Returns ``""`` for empty input. This replaces the previous
    ``target.split("/")[0]`` which produced ``"https:"`` for scheme-prefixed
    URLs and thus never matched schemeless host fallbacks — the root cause of
    same-class findings (TLS/headers/rate-limit) failing to collapse.
    """
    t = _s(target).lower()
    if not t:
        return ""
    if "://" not in t:
        t = "//" + t
    split = urlsplit(t)
    netloc = split.netloc or split.path
    # Drop any userinfo and port; keep the bare host.
    host = netloc.split("@")[-1].split(":")[0]
    return host.strip("/")


def _finding_target(finding: dict[str, Any]) -> str:
    poc = finding.get("proof_of_concept")
    if isinstance(poc, dict):
        for key in ("url", "matched_at", "target"):
            val = _s(poc.get(key))
            if val:
                return val.lower()
    for key in ("url", "target", "asset", "matched_at"):
        val = _s(finding.get(key))
        if val:
            return val.lower()
    return ""


def _finding_port(finding: dict[str, Any]) -> str:
    port = finding.get("port")
    if port not in (None, ""):
        return str(port)
    target = _finding_target(finding)
    match = re.search(r":(\d{1,5})(?:/|$)", target)
    return match.group(1) if match else ""


def _finding_param(finding: dict[str, Any]) -> str:
    poc = finding.get("proof_of_concept")
    if isinstance(poc, dict) and _s(poc.get("parameter")):
        return _s(poc.get("parameter")).lower()
    return _s(finding.get("param")).lower()


def finding_key(finding: dict[str, Any]) -> str:
    """Stable dedup key: ``hash(normalized_title + cwe + target + port + param)``.

    The target host is used (not the full URL) so records differing only by a
    trailing slash or query string collapse together, matching the observed
    duplicate TLS_PROBE / rate-limiting cases.
    """
    title = _normalize_title(finding.get("title"))
    cwe = _s(finding.get("cwe")).upper()
    target = _finding_target(finding)
    host = _host_of(target)
    port = _finding_port(finding)
    param = _finding_param(finding)
    # Noisy check families (rate-limit, security headers, whatweb, TLS probe)
    # collapse per host regardless of the exact (often LLM-paraphrased) wording.
    semantic = _semantic_class(finding)
    basis = f"class:{semantic}|{host}" if semantic else f"{title}|{cwe}|{host}|{port}|{param}"
    return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]


def gate_findings(
    findings: list[dict[str, Any]],
    *,
    scan_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Advisory evidence gate (§5.6): annotate, never drop.

    Every finding is kept and labeled with its :class:`EvidenceQuality`
    (``evidence_quality`` plus the canonical ``evidence_confidence`` label);
    a placeholder title or missing evidence/poc/tool_output yields the
    ``none`` label instead of removal. The returned ``dropped`` list is
    always empty — the tuple signature is retained for call-site
    compatibility.
    """
    kept: list[dict[str, Any]] = []
    none_labeled: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        quality = evidence_quality_of(finding)
        finding["evidence_quality"] = quality.name.lower()
        finding["evidence_confidence"] = quality.name.lower()
        if quality == EvidenceQuality.NONE:
            none_labeled.append(finding)
        kept.append(finding)
    if none_labeled:
        logger.info(
            "finding_gate_advisory",
            extra={
                "scan_id": scan_id,
                "none_evidence": len(none_labeled),
                "kept": len(kept),
                "titles": [(_s(f.get("title")) or "<empty>")[:60] for f in none_labeled[:20]],
            },
        )
    return kept, []


def _fold_into(primary: dict[str, Any], other: dict[str, Any]) -> None:
    """Fold ``other`` into ``primary`` (evidence, strongest severity/CVSS/PoC).

    Occurrence counting is handled by the caller so the survivor can be chosen
    independently of iteration order.
    """
    occ_evidence = primary.setdefault("evidence_occurrences", [])
    other_evidence = _s(other.get("evidence")) or _s(other.get("description"))
    if other_evidence:
        occ_evidence.append(
            {
                "source_tool": _s(other.get("source_tool")) or _s(other.get("source")),
                "evidence": other_evidence[:2000],
            }
        )

    # Keep the strongest severity / CVSS / PoC across duplicates.
    if _SEVERITY_RANK.get(_s(other.get("severity")).lower(), -1) > _SEVERITY_RANK.get(
        _s(primary.get("severity")).lower(), -1
    ):
        primary["severity"] = other.get("severity")
    if (other.get("cvss") or 0.0) > (primary.get("cvss") or 0.0):
        primary["cvss"] = other.get("cvss")
    if not _has_proof_of_concept(primary) and _has_proof_of_concept(other):
        primary["proof_of_concept"] = other.get("proof_of_concept")


def _survivor_sort_key(finding: dict[str, Any]) -> tuple[int, int]:
    """Rank a duplicate for survivor selection: (evidence_quality, severity)."""
    return (
        int(evidence_quality_of(finding)),
        _SEVERITY_RANK.get(_s(finding.get("severity")).lower(), -1),
    )


def dedupe_findings(
    findings: list[dict[str, Any]],
    *,
    scan_id: str | None = None,
) -> list[dict[str, Any]]:
    """Collapse duplicate findings by :func:`finding_key`.

    Among duplicates the **survivor is the record with the strongest evidence**
    (ties keep the earliest), so the retained finding carries the tool-produced
    evidence/PoC rather than an evidence-less LLM paraphrase of the same issue.
    The survivor is annotated with ``occurrences: n`` and an
    ``evidence_occurrences`` list holding the folded duplicates' evidence.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = finding_key(finding)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)

    result: list[dict[str, Any]] = []
    collapsed = 0
    for key in order:
        members = groups[key]
        primary = members[0]
        for candidate in members[1:]:
            # Survivor = strongest evidence, then highest severity (so a
            # collapsed family keeps its most impactful representative row —
            # the read path returns the survivor's DB row, not the folded dict).
            if _survivor_sort_key(candidate) > _survivor_sort_key(primary):
                primary = candidate
        primary["occurrences"] = len(members)
        for member in members:
            if member is not primary:
                _fold_into(primary, member)
        collapsed += len(members) - 1
        result.append(primary)

    if collapsed:
        logger.info(
            "finding_dedupe_collapsed",
            extra={"scan_id": scan_id, "collapsed": collapsed, "unique": len(order)},
        )
    return result


def _dominant_host(findings: list[dict[str, Any]]) -> str:
    """Return the single non-empty host shared by the findings, else ``""``.

    Host-level check families (TLS/headers/rate-limit) are emitted twice: once
    by the tool parser (URL in ``proof_of_concept``) and once as an
    LLM-normalized record with no URL. When every URL-bearing finding points at
    the same host, that host is a safe fallback for the URL-less records so both
    collapse. If findings span multiple hosts (multi-host engagements) there is
    no safe single fallback and ``""`` is returned to avoid over-collapsing.
    """
    hosts = {_host_of(_finding_target(f)) for f in findings if isinstance(f, dict)}
    hosts.discard("")
    return next(iter(hosts)) if len(hosts) == 1 else ""


def gate_and_dedupe_findings(
    findings: list[dict[str, Any]],
    *,
    scan_id: str | None = None,
    enabled: bool = True,
    default_host: str = "",
) -> list[dict[str, Any]]:
    """Compose evidence gating (1.2) and deduplication (1.3).

    When ``enabled`` is ``False`` the findings are returned unchanged (each
    still annotated with ``evidence_quality`` for downstream consumers).

    ``default_host`` is an explicit fallback host for URL-less findings; when
    empty it is derived from the findings themselves (see :func:`_dominant_host`)
    so tool/LLM duplicates of the same host-level issue collapse even when no
    scan target is threaded in.
    """
    if not findings:
        return findings
    if not enabled:
        for finding in findings:
            if isinstance(finding, dict):
                quality_name = evidence_quality_of(finding).name.lower()
                finding.setdefault("evidence_quality", quality_name)
                finding.setdefault("evidence_confidence", quality_name)
        return findings
    kept, _dropped = gate_findings(findings, scan_id=scan_id)
    fallback_host = _host_of(default_host) or _dominant_host(kept)
    if fallback_host:
        for finding in kept:
            if not _host_of(_finding_target(finding)):
                finding["target"] = fallback_host
    return dedupe_findings(kept, scan_id=scan_id)


__all__ = [
    "EvidenceQuality",
    "dedupe_findings",
    "evidence_quality_of",
    "finding_key",
    "gate_and_dedupe_findings",
    "gate_findings",
]
