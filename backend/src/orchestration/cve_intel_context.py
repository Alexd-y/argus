"""EPSS/KEV CVE exploitability intel for phase prompts (P3.2).

Extracts CVE identifiers from a phase input payload and renders a compact
exploitability block (EPSS score/percentile + KEV listing) sourced from the
persisted global threat-intel caches (``epss_scores`` / ``kev_entries``,
refreshed daily by the intel-refresh task — NOT tenant-scoped).

Fail-open by contract: any import/DB/render error yields ``""`` so the phase
prompt is never blocked. The rendered block contains only CVE ids (regex-
constrained character set) and DB numerics — no free text — which makes it
safe to append after prompt sanitization.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

_logger = logging.getLogger("argus.orchestration.cve_intel")

# CVE-YYYY-NNNN+ (NVD ids are 4-7 digits); upper-cased on extraction.
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def extract_cve_ids(payload: Any, *, limit: int = 16) -> list[str]:
    """Unique CVE ids from a JSON-serialisable payload, first-seen order."""
    try:
        blob = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False, default=str)
        )
    except (TypeError, ValueError):
        blob = str(payload)
    seen: dict[str, None] = {}
    for match in _CVE_RE.finditer(blob):
        cid = match.group(0).upper()
        if cid not in seen:
            seen[cid] = None
        if len(seen) >= limit:
            break
    return list(seen)


def render_intel_block(epss: dict[str, Any], kev_listed: set[str]) -> str:
    """Render the prompt block from repository results. Pure — no I/O."""
    if not epss and not kev_listed:
        return ""
    lines = ["=== CVE EXPLOITABILITY INTELLIGENCE (EPSS/KEV) ==="]
    for cid in sorted(set(epss) | set(kev_listed)):
        parts: list[str] = []
        record = epss.get(cid)
        if record is not None:
            parts.append(
                "EPSS score="
                f"{getattr(record, 'epss_score', '?')} "
                f"percentile={getattr(record, 'epss_percentile', '?')}"
            )
        if cid in kev_listed:
            parts.append("KEV: listed (known exploited in the wild)")
        if parts:
            lines.append(f"{cid}: {'; '.join(parts)}")
    lines.append(
        "Use EPSS/KEV to prioritise exploitation effort and to report "
        "real-world exploitability. Do not cite CVEs missing from this list."
    )
    lines.append("=== END CVE EXPLOITABILITY INTELLIGENCE ===")
    return "\n".join(lines)


async def build_cve_intel_context(payload: Any, *, limit: int = 16) -> str:
    """Fail-open EPSS/KEV intel block for a phase prompt ("" when unavailable).

    ``payload`` is the phase input (threat model / findings / assets) — any
    JSON-serialisable structure. CVE ids are extracted from it, looked up in
    the persisted intel caches, and rendered as a compact prompt block.
    """
    cve_ids = extract_cve_ids(payload, limit=limit)
    if not cve_ids:
        return ""
    try:
        from src.db.session import async_session_factory
        from src.findings.epss_persistence import EpssScoreRepository
        from src.findings.kev_persistence import KevCatalogRepository

        async with async_session_factory() as session:
            epss_map = await EpssScoreRepository(session).get_many(cve_ids)
            kev_set = await KevCatalogRepository(session).get_listed_set(cve_ids)
    except Exception as exc:  # fail-open — intel never blocks a phase
        _logger.warning(
            "cve_intel_context_lookup_failed",
            extra={"event": "cve_intel_context_lookup_failed", "error": str(exc)},
        )
        return ""
    try:
        return render_intel_block(epss_map, kev_set)
    except Exception:  # pragma: no cover — defensive; render is pure
        return ""


__all__ = ["build_cve_intel_context", "extract_cve_ids", "render_intel_block"]
