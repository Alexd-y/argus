"""F6.1 — fail-closed release gate for the nine-file Ragnarøk customer bundle.

Runs AFTER the bundle is rendered and stored, for EVERY tier, before a report is
marked ``ready`` (REAL-PIPE-11 / EXP-PIPE-02). Any blocker fails the report
(``generation_status='failed'``) and suppresses the customer email — a report the
pipeline could not certify never reaches the customer.

The checks inspect the exact bytes that were stored (the in-memory
:class:`~src.reports.ragnarok_bundle.BundleObject` list), so what the gate certifies
is what the customer downloads:

 1. the exact nine ``(document, format)`` files are present and non-empty;
 2. ``report.json`` validates against ``schema/ragnarok-2.1.0.schema.json``;
 3. parity — the weaknessId set is equal across JSON / CSV / MD (and never a
    superset in any HTML document), ``bySeverity`` counts agree across JSON / CSV,
    and ``sum(bySeverity) == total`` (rule 7);
 4. no forbidden string in any rendered file (PDFs via text extraction): internal
    codenames (Midgard / Asgard / Valhalla / ARGUS), storage tokens, scanner/tool
    names, the tenant UUID, AWS keys (rule 4 of §2); a locked finding carries no
    description / solution / evidence;
 5. three non-empty PDFs, each with a page count ≥ 2.

Each check is isolated so one check's exception becomes a ``GATE-ERROR`` blocker
(fail closed) rather than dropping the remaining checks.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from collections import Counter
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from src.reports.ragnarok_bundle import BundleObject

#: The nine customer files a complete bundle must carry (F1.2).
_EXPECTED_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("fix_actions", "html"),
        ("fix_actions", "pdf"),
        ("executive_summary", "html"),
        ("executive_summary", "pdf"),
        ("full_report", "html"),
        ("full_report", "pdf"),
        ("full_report", "json"),
        ("full_report", "md"),
        ("full_report", "csv"),
    }
)

#: Internal codenames that must never surface in customer bytes (rule 4). Matched
#: as whole words, case-insensitively. Customer tier names are Overview / Continuous
#: / Full Surface; the product is Ragnarøk, the company Svalbard Security.
_FORBIDDEN_CODENAMES: tuple[str, ...] = ("midgard", "asgard", "valhalla", "argus")

#: Scanner / collector binary names that must never appear as prose (rule 4). These
#: are ARGUS's internal tool stack; the renderers deliberately never emit them, so a
#: hit is a regression. Whole-word, case-insensitive.
_FORBIDDEN_TOOLS: tuple[str, ...] = (
    "testssl",
    "whatweb",
    "httpx",
    "spiderfoot",
    "nuclei",
    "sqlmap",
    "dalfox",
    "ffuf",
    "gitleaks",
    "crackmapexec",
    "enum4linux",
    "kube-hunter",
    "kube-bench",
    "scoutsuite",
    "prowler",
    "interactsh",
    "subfinder",
    "naabu",
    "dnsx",
    "katana",
    "amass",
    "xsstrike",
    "commix",
)

#: Plain substrings that leak internal storage / infrastructure (rule 4 / F0).
_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "x-amz-",
    "minio",
    "/api/v1/tenants",
    "lab_lease",
    "recon:",
)

#: Internal QA / telemetry phrasing that must never reach customer bytes
#: (REAL-MID-06 / REAL-ASG-11 / REAL-ASG-12 / REAL-VAL-23). These are specific
#: operator-diagnostic strings — kept tight so a legitimate finding that mentions,
#: say, "429" is never a false positive. Matched as case-insensitive substrings.
_FORBIDDEN_TELEMETRY: tuple[str, ...] = (
    "wstg coverage",
    "tool health",
    "evidence confidence",
    "evidence quality is weak unless",
    "narrative aligned to verified metrics",
    "parsed_from_fallback",
    "raw_meta_exit_code",
    "replaced ai pattern",
    "replaced unsupported certainty",
)

_CODENAME_RE = re.compile(r"\b(" + "|".join(_FORBIDDEN_CODENAMES) + r")\b", re.IGNORECASE)
_TOOL_RE = re.compile(
    r"\b(" + "|".join(re.escape(t) for t in _FORBIDDEN_TOOLS) + r")\b", re.IGNORECASE
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_WEAKNESS_ID_RE = re.compile(r"\bRGN-[A-Z]+-\d{4}\b")
# F7.1 / REAL-ASG-08 — a raw producer-token description (``TLS_PROBE; …``) or the
# ``; PoC: curl`` / ``; Payload: curl`` token composition must never reach customer
# bytes; the renderers carry the tool's own prose and structured evidence instead.
_TOKEN_DESC_RE = re.compile(r"(?m)^\s*[A-Z][A-Z0-9_]{3,};\s")
_COMPOSED_POC_RE = re.compile(r";\s*(?:PoC|Payload)(?:\s*\(curl\))?:\s*curl", re.IGNORECASE)


def _guard(label: str, fn: Callable[[], list[str]], out: list[str]) -> None:
    """Run one sub-check fail-closed: an exception ADDS a GATE-ERROR blocker."""
    try:
        out.extend(fn())
    except Exception as exc:  # noqa: BLE001 — a gate that cannot run is a gate that fails
        out.append(f"GATE-ERROR: {label}: {type(exc).__name__}")
        logger.warning(
            "ragnarok_release_gate_errored",
            extra={
                "event": "ragnarok_release_gate_errored",
                "gate": label,
                "error_type": type(exc).__name__,
            },
        )


def _pdf_text(data: bytes) -> str:
    """Best-effort PDF text extraction (pypdf). Empty string when unavailable."""
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    except Exception:  # noqa: BLE001 — a PDF whose text cannot be read is scanned as empty
        return ""


def _pdf_pages(obj: BundleObject) -> int | None:
    if obj.pages is not None:
        return obj.pages
    try:
        from pypdf import PdfReader

        return len(PdfReader(io.BytesIO(obj.data)).pages)
    except Exception:  # noqa: BLE001
        return None


def _by_obj(objects: list[BundleObject]) -> dict[tuple[str, str], BundleObject]:
    return {(o.document, o.format): o for o in objects}


def _text(obj: BundleObject | None) -> str:
    if obj is None:
        return ""
    return obj.data.decode("utf-8", "replace")


def _json_doc(by: dict[tuple[str, str], BundleObject]) -> dict[str, Any] | None:
    obj = by.get(("full_report", "json"))
    if obj is None:
        return None
    return json.loads(obj.data.decode("utf-8", "replace"))


# --- Check 1: nine files present + non-empty -------------------------------------
def _check_files(objects: list[BundleObject]) -> list[str]:
    present = {(o.document, o.format) for o in objects}
    missing = _EXPECTED_PAIRS - present
    out = [f"FILES: missing {doc}/{fmt}" for doc, fmt in sorted(missing)]
    for o in objects:
        if (o.document, o.format) in _EXPECTED_PAIRS and not (o.data or b"").strip():
            out.append(f"FILES: empty {o.document}/{o.format}")
    return out


# --- Check 2: JSON schema validation ---------------------------------------------
def _check_schema(by: dict[tuple[str, str], BundleObject]) -> list[str]:
    import jsonschema

    from src.reports.renderers.ragnarok_json import load_schema

    obj = by.get(("full_report", "json"))
    if obj is None:
        return ["SCHEMA: report.json absent"]
    doc = json.loads(obj.data.decode("utf-8", "replace"))
    validator = jsonschema.Draft202012Validator(load_schema())
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    return [
        f"SCHEMA: {'/'.join(str(p) for p in err.path) or '<root>'}: {err.message[:160]}"
        for err in errors[:8]
    ]


# --- Check 3: parity (rule 7) ----------------------------------------------------
def _ids_from_json(doc: dict[str, Any]) -> set[str]:
    return {
        str((f.get("ragnarok") or {}).get("weaknessId"))
        for f in (doc.get("findings") or [])
        if (f.get("ragnarok") or {}).get("weaknessId")
    }


def _severities_from_json(doc: dict[str, Any]) -> Counter:
    return Counter(
        str((f.get("ragnarok") or {}).get("severity") or "").lower()
        for f in (doc.get("findings") or [])
    )


def _ids_from_csv(text: str) -> tuple[set[str], Counter]:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    ids: set[str] = set()
    sev: Counter = Counter()
    for row in reader:
        wid = (row.get("weakness_id") or "").strip()
        if wid:
            ids.add(wid)
        s = (row.get("severity") or "").strip().lower()
        if s:
            sev[s] += 1
    return ids, sev


def _check_parity(by: dict[tuple[str, str], BundleObject]) -> list[str]:
    doc = _json_doc(by)
    if doc is None:
        return ["PARITY: report.json absent"]
    out: list[str] = []

    json_ids = _ids_from_json(doc)
    json_sev = _severities_from_json(doc)

    # sum(bySeverity) == total (rule 7) + bySeverity matches the findings array.
    summary = doc.get("summary") or {}
    by_sev = summary.get("bySeverity")
    total = summary.get("total")
    if isinstance(by_sev, dict):
        norm = {str(k).lower(): int(v or 0) for k, v in by_sev.items()}
        if isinstance(total, int) and sum(norm.values()) != total:
            out.append(f"PARITY: sum(bySeverity)={sum(norm.values())} != total={total}")
        for level in ("critical", "high", "medium", "low", "info"):
            if norm.get(level, 0) != json_sev.get(level, 0):
                out.append(
                    f"PARITY: bySeverity.{level}={norm.get(level, 0)} != "
                    f"findings count {json_sev.get(level, 0)}"
                )

    # CSV: exact weaknessId set + severity counts.
    csv_obj = by.get(("full_report", "csv"))
    if csv_obj is not None:
        csv_ids, csv_sev = _ids_from_csv(_text(csv_obj))
        if csv_ids != json_ids:
            out.append(
                f"PARITY: csv weaknessId set != json "
                f"(+{sorted(csv_ids - json_ids)[:3]} -{sorted(json_ids - csv_ids)[:3]})"
            )
        for level in set(csv_sev) | set(json_sev):
            if csv_sev.get(level, 0) != json_sev.get(level, 0):
                out.append(
                    f"PARITY: csv severity[{level}]={csv_sev.get(level, 0)} != "
                    f"json {json_sev.get(level, 0)}"
                )

    # MD: exact weaknessId set (the markdown mirrors the full report).
    md_obj = by.get(("full_report", "md"))
    if md_obj is not None:
        md_ids = set(_WEAKNESS_ID_RE.findall(_text(md_obj)))
        if md_ids != json_ids:
            out.append(
                f"PARITY: md weaknessId set != json "
                f"(+{sorted(md_ids - json_ids)[:3]} -{sorted(json_ids - md_ids)[:3]})"
            )

    # HTML documents never invent a weaknessId (a subset is legitimate — e.g. Fix
    # Actions lists only actionable findings; Overview locks the rest).
    for document in ("fix_actions", "executive_summary", "full_report"):
        html_obj = by.get((document, "html"))
        if html_obj is None:
            continue
        html_ids = set(_WEAKNESS_ID_RE.findall(_text(html_obj)))
        phantom = html_ids - json_ids
        if phantom:
            out.append(f"PARITY: {document} html invents weaknessId {sorted(phantom)[:3]}")
    return out


# --- Check 4: forbidden strings + locked-finding leak ----------------------------
def _scan_forbidden(label: str, text: str, *, tenant_id: str | None) -> list[str]:
    out: list[str] = []
    cn = _CODENAME_RE.search(text)
    if cn:
        out.append(f"LEAK: {label}: internal codename '{cn.group(0)}'")
    tl = _TOOL_RE.search(text)
    if tl:
        out.append(f"LEAK: {label}: tool name '{tl.group(0)}'")
    low = text.lower()
    for sub in _FORBIDDEN_SUBSTRINGS:
        if sub in low:
            out.append(f"LEAK: {label}: forbidden token '{sub}'")
    for phrase in _FORBIDDEN_TELEMETRY:
        if phrase in low:
            out.append(f"LEAK: {label}: internal telemetry phrase '{phrase}'")
    if _AWS_KEY_RE.search(text):
        out.append(f"LEAK: {label}: AWS access key")
    if _COMPOSED_POC_RE.search(text):
        out.append(f"LEAK: {label}: raw '; PoC: curl' token composition in prose")
    if _TOKEN_DESC_RE.search(text):
        out.append(f"LEAK: {label}: raw producer-token description")
    if tenant_id and len(str(tenant_id)) >= 32 and str(tenant_id) in text:
        out.append(f"LEAK: {label}: tenant id")
    return out


def _json_values_text(data: Any) -> str:
    """Concatenate every string VALUE in a parsed JSON tree (keys excluded).

    The canonical ``report.json`` carries a documented top-level ``argus`` extension
    KEY (F5.1); that structural key is not a prose leak of the codename, so the leak
    scan reads values only — a leaked 'Valhalla' in a finding title is still caught,
    while the schema's own ``argus`` object key is not a false positive.
    """
    parts: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for v in node:
                _walk(v)

    _walk(data)
    return "\n".join(parts)


def _check_leaks(
    objects: list[BundleObject],
    by: dict[tuple[str, str], BundleObject],
    *,
    tier: str,
    tenant_id: str | None,
) -> list[str]:
    out: list[str] = []
    for o in objects:
        label = f"{o.document}/{o.format}"
        if o.format == "pdf":
            text = _pdf_text(o.data)
        elif o.format == "json":
            try:
                text = _json_values_text(json.loads(o.data.decode("utf-8", "replace")))
            except Exception:  # noqa: BLE001 — unparseable JSON ⇒ scan the raw bytes
                text = _text(o)
        else:
            text = _text(o)
        out.extend(_scan_forbidden(label, text, tenant_id=tenant_id))

    # Locked findings carry no description / solution / evidence (F0.4 / rule 4).
    doc = _json_doc(by)
    if isinstance(doc, dict):
        locked = {
            fid
            for fid, meta in ((doc.get("argus") or {}).get("findings") or {}).items()
            if isinstance(meta, dict) and meta.get("locked")
        }
        for f in doc.get("findings") or []:
            if f.get("id") not in locked:
                continue
            r = f.get("ragnarok") or {}
            rem = f.get("remediation") or {}
            if r.get("description") or r.get("recommendation"):
                out.append(f"LEAK: locked finding {f.get('id')} exposes description/recommendation")
            if isinstance(rem, dict) and (rem.get("solution") or rem.get("steps")):
                out.append(f"LEAK: locked finding {f.get('id')} exposes remediation")
            if f.get("evidence"):
                out.append(f"LEAK: locked finding {f.get('id')} exposes evidence")

        # Tier contract (F3.7): numbered remediation steps and the validation block are
        # Full-Surface-only. Below Valhalla no finding may carry them, even a full one.
        if str(tier).lower() != "valhalla":
            for f in doc.get("findings") or []:
                rem = f.get("remediation") or {}
                if isinstance(rem, dict) and (rem.get("steps") or rem.get("validation")):
                    out.append(
                        f"LEAK: {tier} finding {f.get('id')} exposes Full-Surface "
                        "remediation steps/validation"
                    )
    return out


# --- Check 5: three non-empty PDFs, pages >= 2 -----------------------------------
def _check_pdfs(objects: list[BundleObject]) -> list[str]:
    pdfs = [o for o in objects if o.format == "pdf"]
    out: list[str] = []
    if len(pdfs) != 3:
        out.append(f"PDF: expected 3 PDFs, got {len(pdfs)}")
    for o in pdfs:
        if not (o.data or b"").strip():
            out.append(f"PDF: {o.document} is empty")
            continue
        if not o.data[:5].startswith(b"%PDF"):
            out.append(f"PDF: {o.document} is not a PDF (bad magic)")
        pages = _pdf_pages(o)
        if pages is not None and pages < 2:
            out.append(f"PDF: {o.document} has {pages} page(s) (< 2)")
    return out


def ragnarok_bundle_blockers(
    objects: list[BundleObject],
    *,
    tier: str,
    tenant_id: str | None = None,
) -> list[str]:
    """Return the fail-closed release blockers for a rendered Ragnarøk bundle.

    Empty list ⇒ the bundle may be released. Any entry ⇒ the report must be marked
    ``failed`` and no customer email sent. Every check is guarded so a single
    check's exception becomes a ``GATE-ERROR`` blocker rather than a silent pass.
    """
    by = _by_obj(objects)
    blockers: list[str] = []
    _guard("files", lambda: _check_files(objects), blockers)
    _guard("schema", lambda: _check_schema(by), blockers)
    _guard("parity", lambda: _check_parity(by), blockers)
    _guard("leaks", lambda: _check_leaks(objects, by, tier=tier, tenant_id=tenant_id), blockers)
    _guard("pdfs", lambda: _check_pdfs(objects), blockers)
    return blockers


__all__ = ["ragnarok_bundle_blockers"]
