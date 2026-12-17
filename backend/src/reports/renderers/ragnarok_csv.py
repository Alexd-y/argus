"""Flat findings.csv export (Ragnarøk §4.3).

One row per finding, rendered from the tier-projected ragnarok document so it
inherits the same leak gating as every other format. UTF-8 **with BOM** (Excel),
RFC 4180 quoting (``\\r\\n`` terminator, minimal quoting), and CSV-injection
neutralisation (a cell starting with ``= + - @`` is prefixed with ``'``).

Locked findings: the paid columns (summary, solution, validation) are already
null in the projected document, so they render empty and ``locked=true``.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from src.reports.generators import ReportData
from src.reports.renderers._redact import redact_internal_paths
from src.reports.renderers.ragnarok_json import build_ragnarok_json

CSV_COLUMNS: tuple[str, ...] = (
    "weakness_id",
    "title",
    "severity",
    "risk_score",
    "category",
    "type",
    "owner",
    "host",
    "ip",
    "port",
    "protocol",
    "url",
    "first_seen",
    "status",
    "cwe",
    "cve",
    "summary",
    "solution",
    "validation",
    "references",
    "iso27001",
    "soc2",
    "visibility",
    "locked",
)

# Formula-injection lead chars. Includes the control chars Excel/Sheets also treat
# as a formula start (tab / CR / LF), and we check the first char AFTER stripping
# leading whitespace+controls so " =cmd" is caught too.
_INJECTION_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _neutralize(value: Any) -> str:
    """Stringify + neutralise a spreadsheet formula-injection lead character."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    s = str(value)
    if not s:
        return s
    lead = s[0]
    stripped = s.lstrip(" \t\r\n")
    if lead in _INJECTION_PREFIXES or (stripped and stripped[0] in _INJECTION_PREFIXES):
        return "'" + s
    return s


def _join(values: Any, *, key: str | None = None, sep: str = "; ") -> str:
    out: list[str] = []
    for v in values or []:
        if key and isinstance(v, dict):
            item = v.get(key) or v.get("url") or v.get("title") or ""
        elif isinstance(v, dict):
            item = v.get("id") or v.get("url") or v.get("title") or ""
        else:
            item = v
        if item:
            out.append(str(item))
    return sep.join(out)


def _row_for(finding: dict[str, Any]) -> dict[str, str]:
    r = finding.get("ragnarok", {}) or {}
    target = finding.get("target", {}) or {}
    cls = finding.get("classification", {}) or {}
    rem = finding.get("remediation") or {}
    fw = cls.get("frameworkMappings") or {}
    labels = (finding.get("metadata", {}) or {}).get("labels", {}) or {}
    visibility = str(labels.get("visibility") or "full")
    refs = _join((rem or {}).get("references"), key="url")
    return {
        "weakness_id": r.get("weaknessId", ""),
        "title": r.get("title", ""),
        "severity": r.get("severity", ""),
        "risk_score": r.get("riskScore", ""),
        "category": r.get("category", ""),
        "type": r.get("weaknessType", ""),
        # Owner is not paid detail — prefer the top-level field so locked/short rows
        # still carry an owner (MAP-OWNER-10).
        "owner": r.get("suggestedOwner") or (rem or {}).get("suggestedOwner", "") or "",
        "host": target.get("host", "") or "",
        "ip": target.get("ipAddress", "") or "",
        "port": target.get("port", "") or "",
        "protocol": target.get("protocol", "") or "",
        "url": target.get("url", "") or "",
        "first_seen": (finding.get("timestamps") or {}).get("firstSeenAt", "") or "",
        "status": r.get("status", ""),
        "cwe": _join(cls.get("cwe")),
        "cve": _join(cls.get("cve")),
        "summary": r.get("summary", "") or "",
        "solution": (rem or {}).get("solution", "") or "",
        "validation": (rem or {}).get("validation", "") or "",
        "references": refs,
        "iso27001": _join(fw.get("iso27001"), key="id"),
        "soc2": _join(fw.get("soc2"), key="id"),
        # EXP-CSV-16 — ``visibility`` is the three-state label; ``locked`` is TRUE for
        # both locked and short rows (anything whose paid columns are gated), so a
        # reader never mistakes a gated Asgard short row for a complete one.
        "visibility": visibility,
        "locked": visibility != "full",
    }


def render_findings_csv_doc(doc: dict[str, Any]) -> str:
    """Render a findings.csv string (BOM-prefixed) from a ragnarok document dict."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for finding in doc.get("findings", []) or []:
        row = _row_for(finding)
        writer.writerow([_neutralize(row[col]) for col in CSV_COLUMNS])
    # UTF-8 BOM so Excel detects UTF-8. C-29 / F0.5: redact any leaked internal
    # storage key to its basename (applied after the BOM so the BOM is preserved).
    return "﻿" + redact_internal_paths(buf.getvalue())


def render_findings_csv(
    data: ReportData, *, tier: str, context: dict[str, Any] | None = None
) -> str:
    """Render findings.csv from a tier-projected ReportData."""
    doc = build_ragnarok_json(data, tier=tier, context=context)
    return render_findings_csv_doc(doc)


__all__ = ["CSV_COLUMNS", "render_findings_csv", "render_findings_csv_doc"]
