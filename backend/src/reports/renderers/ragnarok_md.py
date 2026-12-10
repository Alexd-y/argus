"""Readable Markdown export (Ragnarøk §4.3).

Mirrors the Full Report section order of the tier, rendered from the same
tier-projected ragnarok document as every other format (so leak gating is
shared). GitHub-flavoured tables, severity as text (``**CRITICAL 9.9**``),
proof fenced in code blocks, and NO HTML.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from src.reports.generators import ReportData
from src.reports.ragnarok_sections import (
    KIND_ASSETS_APPENDIX,
    KIND_COMPLIANCE,
    KIND_DARK_WEB,
    KIND_EXECUTIVE_SUMMARY,
    KIND_WEAKNESS_DETAILS,
    KIND_WEAKNESS_SUMMARY,
    Section,
    build_sections,
)
from src.reports.renderers._redact import redact_internal_paths
from src.reports.renderers.ragnarok_json import build_ragnarok_json

_BACKTICK_RUN = re.compile(r"`+")
# Characters that would break out of / confuse a Markdown link target.
_URL_UNSAFE = {"(": "%28", ")": "%29", "<": "%3C", ">": "%3E", " ": "%20", '"': "%22"}
# A URL containing any of these is rejected outright (parser-differential defence).
_URL_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f\s\\]")
# Inline-Markdown control characters backslash-escaped in link text / plain fallbacks.
_MD_INLINE = re.compile(r"([\\`*_\[\]()<>!#|~])")


def _esc_inline(value: Any) -> str:
    """Escape every inline-Markdown control char in free text (link titles, prose)."""
    s = str(value if value is not None else "").replace("\n", " ").strip()
    return _MD_INLINE.sub(r"\\\1", s)


_TIER_LABEL = {"midgard": "Overview", "asgard": "Continuous", "valhalla": "Full Surface"}
_NEXT_TIER = {"midgard": "Continuous", "asgard": "Full Surface"}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}


def _esc(value: Any) -> str:
    """Escape GFM table-breaking characters in a cell."""
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def _sev_text(r: dict[str, Any]) -> str:
    sev = str(r.get("severity", "")).upper()
    score = r.get("riskScore")
    return f"**{sev} {score}**" if score is not None else f"**{sev}**"


def _sorted_findings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    # FA-11 — severity, then riskScore desc, then stable document order (no title key).
    return sorted(
        doc.get("findings", []) or [],
        key=lambda f: (
            _SEV_ORDER.get(str(f.get("ragnarok", {}).get("severity", "")).lower(), 9),
            -float(f.get("ragnarok", {}).get("riskScore") or 0),
        ),
    )


def _fmt_date(iso: Any) -> str:
    """Format an ISO timestamp as 'Nov 28, 2026, 5:29 PM UTC' (reference form)."""
    if not iso:
        return "—"
    try:
        from datetime import datetime

        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return str(iso)
    hour = dt.hour % 12 or 12
    ampm = "AM" if dt.hour < 12 else "PM"
    return f"{dt.strftime('%b')} {dt.day}, {dt.year}, {hour}:{dt.minute:02d} {ampm} UTC"


def _md_exec_summary_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    summary = doc.get("summary", {}) or {}
    by_sev = summary.get("bySeverity", {}) or {}
    out = ["| Severity | Count |", "| --- | ---: |"]
    for key in ("critical", "high", "medium", "low", "info"):
        out.append(f"| {key.title()} | {int(by_sev.get(key, 0) or 0)} |")
    out.append(f"| **Total** | **{summary.get('total', 0)}** |")
    out.append("")
    if summary.get("assessmentBasis"):
        out.append(f"_{_esc(summary['assessmentBasis'])}_")
        out.append("")
    return out


def _md_weakness_summary_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    # MAP-TIME-12 / REAL-RR-12 — one row per weakness id, with Count and First Seen.
    groups: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for f in _sorted_findings(doc):
        r = f.get("ragnarok", {}) or {}
        wid = r.get("weaknessId") or ""
        ts = (f.get("timestamps") or {}).get("firstSeenAt")
        if wid not in groups:
            groups[wid] = {"count": 0, "first": ts, "f": f}
            order.append(wid)
        groups[wid]["count"] += 1
        if ts and (groups[wid]["first"] is None or str(ts) < str(groups[wid]["first"])):
            groups[wid]["first"] = ts
    out = [
        "| Count | First Seen | Name | Weakness ID | Type | Severity |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]
    for wid in order:
        g = groups[wid]
        r = g["f"].get("ragnarok", {}) or {}
        out.append(
            f"| {g['count']} | {_esc(_fmt_date(g['first']))} | {_esc(r.get('title'))} "
            f"| {_esc(wid)} | {_esc(r.get('weaknessType'))} | {_sev_text(r)} |"
        )
    out.append("")
    return out


def _md_weakness_details_body(doc: dict[str, Any], tier: str) -> list[str]:
    out: list[str] = []
    for f in _sorted_findings(doc):
        r = f.get("ragnarok", {}) or {}
        locked = bool((f.get("metadata", {}) or {}).get("labels", {}).get("locked"))
        out.append(f"#### {_esc(r.get('weaknessId'))}: {_esc(r.get('title'))} — {_sev_text(r)}")
        out.append("")
        if locked:
            nxt = _NEXT_TIER.get(tier, "a higher tier")
            out.append(f"> _Available in {nxt}: evidence, impact and step-by-step fix._")
            out.append("")
            continue
        if r.get("description"):
            out.append(_esc_block(r["description"]))
            out.append("")
        # Affected Asset (DES-FR-13 / VAL-TGT-25).
        t = f.get("target") or {}
        if any(t.get(k) for k in ("host", "ipAddress", "url", "resource", "port")):
            asset = t.get("host") or t.get("resource") or "—"
            service = (
                f"{(t.get('protocol') or 'tcp').upper()} / {t.get('port')}"
                if t.get("port")
                else "—"
            )
            location = t.get("url") or t.get("resource") or "—"
            out.append(
                f"**Affected asset.** `{_esc(asset)}` · IP `{_esc(t.get('ipAddress') or '—')}` · "
                f"{_esc(service)} · `{_esc(location)}`"
            )
            out.append("")
        # Proof (REAL-RR-02 / TIER-ALL-06) — evidence sentence + matched-at / method,
        # and the raw HTTP block (Valhalla). Rendered whenever ANY evidence field is
        # present, never gated solely on the summary.
        ev = f.get("evidence") or {}
        ev_summary = ev.get("summary")
        matched = ev.get("matchedAt")
        extracted = ev.get("extractedResults") or []
        method = ev.get("assessmentMethod") or []
        http = ev.get("http") or []
        if ev_summary or matched or extracted or method or http:
            if ev_summary:
                out.append("**Evidence.** " + _esc_block(ev_summary))
                out.append("")
            kv: list[str] = []
            if matched:
                kv.append(f"matched at: {matched}")
            if extracted:
                kv.append("extracted: " + "; ".join(str(x) for x in extracted))
            if method:
                kv.append("method: " + ", ".join(str(m) for m in method))
            if kv:
                out.append("> " + "  \n> ".join(_esc_inline(x) for x in kv))
                out.append("")
            if http:
                body = "\n".join(str(block)[:2000] for block in http)
                fence = _code_fence(body)
                out.append(fence)
                out.append(body)
                out.append(fence)
                out.append("")
        rem = f.get("remediation")
        if rem:
            if rem.get("solution"):
                out.append("**Mitigation.** " + _esc_block(rem["solution"]))
                out.append("")
            steps = rem.get("steps") or []
            if steps:  # steps render independently of the solution (VAL-MAP-03)
                for i, step in enumerate(steps, 1):
                    out.append(f"{i}. {_esc_block(step)}")
                out.append("")
            if rem.get("validation"):
                out.append("**How to validate.** " + _esc_block(rem["validation"]))
                out.append("")
            refs = rem.get("references") or []
            if refs:
                out.append("**References:** " + ", ".join(_ref_md(ref) for ref in refs))
                out.append("")
        # Owner is not paid detail — emit for every finding (MAP-OWNER-10).
        owner = r.get("suggestedOwner") or (rem or {}).get("suggestedOwner")
        if owner:
            out.append(f"**Suggested owner:** {_esc(owner)}")
            out.append("")
    return out


def _md_compliance_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    out: list[str] = []
    for fw in doc.get("frameworks") or []:
        out.append(
            f"- **{_esc(fw.get('name'))}** ({_esc(fw.get('id'))}) — {_esc(fw.get('mappingBasis'))}"
        )
    out.append("")
    return out


def _md_dark_web_body(doc: dict[str, Any], tier: str) -> list[str]:
    dw = doc.get("darkWeb") or {}
    # DES-ES-14 / TIER-ASG-03 — the Secret column is Full Surface only.
    show_secret = (tier or "").strip().lower() == "valhalla"
    s = dw.get("summary") or {}
    out = [
        f"Monitored `{_esc(dw.get('query'))}` — "
        f"{s.get('accounts') or 0} account(s), {s.get('plaintext') or 0} plaintext, "
        f"{s.get('hashed') or 0} hashed.",
        "",
    ]
    exposures = dw.get("exposures") or []
    if exposures:
        if show_secret:
            out.append("| Identity | Source | Kind | Secret (redacted) | Severity |")
            out.append("| --- | --- | --- | --- | --- |")
            for e in exposures:
                out.append(
                    f"| {_esc(e.get('identity'))} | {_esc(e.get('source'))} | {_esc(e.get('secretKind'))} "
                    f"| `{_esc(e.get('secret'))}` | {_esc(e.get('severity'))} |"
                )
        else:
            out.append("| Identity | Source | Kind | Severity |")
            out.append("| --- | --- | --- | --- |")
            for e in exposures:
                out.append(
                    f"| {_esc(e.get('identity'))} | {_esc(e.get('source'))} | {_esc(e.get('secretKind'))} "
                    f"| {_esc(e.get('severity'))} |"
                )
        out.append("")
    return out


def _md_assets_appendix_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    sd = doc.get("subdomains") or {}
    return [
        f"{sd.get('discovered') or 0} subdomain(s) discovered for `{_esc(sd.get('target'))}`.",
        "",
    ]


def _md_emit_body(section: Section, doc: dict[str, Any], tier: str) -> list[str]:
    kind = section.kind
    if kind == KIND_EXECUTIVE_SUMMARY:
        return _md_exec_summary_body(doc, tier)
    if kind == KIND_WEAKNESS_SUMMARY:
        return _md_weakness_summary_body(doc, tier)
    if kind == KIND_WEAKNESS_DETAILS:
        return _md_weakness_details_body(doc, tier)
    if kind == KIND_COMPLIANCE:
        return _md_compliance_body(doc, tier)
    if kind == KIND_DARK_WEB:
        return _md_dark_web_body(doc, tier)
    if kind == KIND_ASSETS_APPENDIX:
        return _md_assets_appendix_body(doc, tier)
    return []  # findings container; its children carry the content


def _render_section_md(section: Section, doc: dict[str, Any], tier: str) -> list[str]:
    out = [f"## {section.label}", ""]
    out.extend(_md_emit_body(section, doc, tier))
    for child in section.children:
        out.append(f"### {child.label}")
        out.append("")
        out.extend(_md_emit_body(child, doc, tier))
    return out


def _render_md(doc: dict[str, Any], *, tier: str) -> str:
    report = doc.get("report", {}) or {}
    lines: list[str] = []
    a = lines.append

    a(f"# External Security Assessment — {_TIER_LABEL.get(tier, tier.title())}")
    a("")
    a(f"**Assessment:** {_esc(report.get('assessmentName'))}  ")
    a(f"**Client:** {_esc((report.get('client') or {}).get('name'))}  ")
    a(f"**Domain:** {_esc((report.get('scope') or {}).get('domain'))}  ")
    a(f"**Completed:** {_esc(report.get('completedAt'))}  ")
    a(f"**Schema:** {doc.get('agent', {}).get('schemaVersion')}")
    a("")

    # report.md mirrors the Full Report section list and numbering (F5.2 / VAL-MD-24).
    for section in build_sections(doc, tier, "full_report"):
        lines.extend(_render_section_md(section, doc, tier))

    a(
        f"_Schema {doc.get('agent', {}).get('schemaVersion')} · {_esc(report.get('assessmentName'))}_"
    )
    return "\n".join(lines) + "\n"


def _esc_block(text: Any) -> str:
    """Escape a prose block for Markdown body (collapse, strip HTML angle brackets)."""
    s = str(text if text is not None else "")
    return s.replace("<", "&lt;").replace(">", "&gt;").strip()


def _code_fence(text: str) -> str:
    """A backtick fence strictly longer than the longest backtick run in *text*."""
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN.finditer(text)), default=0)
    return "`" * max(3, longest + 1)


def _safe_url(url: str) -> str | None:
    """Return a percent-encoded http/https URL, or None if unsafe.

    Rejects any URL whose raw form contains control chars, whitespace or a
    backslash (closes the urlparse-vs-Markdown parser differential), then
    percent-encodes the remaining link-breaking characters.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    if _URL_FORBIDDEN.search(url):
        return None
    return "".join(_URL_UNSAFE.get(ch, ch) for ch in url)


def _ref_md(ref: Any) -> str:
    if isinstance(ref, dict):
        title = ref.get("title") or ref.get("url") or ""
        url = ref.get("url") or ""
        safe = _safe_url(str(url)) if url else None
        return f"[{_esc_inline(title)}]({safe})" if safe else _esc_inline(title)
    return _esc_inline(ref)


def render_markdown(data: ReportData, *, tier: str, context: dict[str, Any] | None = None) -> str:
    """Render the tier's readable Markdown report from a projected ReportData."""
    doc = build_ragnarok_json(data, tier=tier, context=context)
    # C-29 / F0.5 — redact any leaked internal storage key to its basename.
    return redact_internal_paths(_render_md(doc, tier=(tier or "midgard").strip().lower()))


__all__ = ["render_markdown"]
