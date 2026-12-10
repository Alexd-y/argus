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


def _render_md(doc: dict[str, Any], *, tier: str) -> str:
    report = doc.get("report", {}) or {}
    summary = doc.get("summary", {}) or {}
    by_sev = summary.get("bySeverity", {}) or {}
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

    # 1. Executive Summary
    a("## 1. Executive Summary")
    a("")
    a("| Severity | Count |")
    a("| --- | ---: |")
    for key in ("critical", "high", "medium", "low", "info"):
        a(f"| {key.title()} | {int(by_sev.get(key, 0) or 0)} |")
    a(f"| **Total** | **{summary.get('total', 0)}** |")
    a("")
    if summary.get("assessmentBasis"):
        a(f"_{_esc(summary['assessmentBasis'])}_")
        a("")

    # 2. Findings
    findings = _sorted_findings(doc)
    a("## 2. Findings")
    a("")
    a("### 2.1 Weakness Summary")
    a("")
    # MAP-TIME-12 / REAL-RR-12 — one row per weakness id, with Count and First Seen.
    groups: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for f in findings:
        r = f.get("ragnarok", {}) or {}
        wid = r.get("weaknessId") or ""
        ts = (f.get("timestamps") or {}).get("firstSeenAt")
        if wid not in groups:
            groups[wid] = {"count": 0, "first": ts, "f": f}
            order.append(wid)
        groups[wid]["count"] += 1
        if ts and (groups[wid]["first"] is None or str(ts) < str(groups[wid]["first"])):
            groups[wid]["first"] = ts
    a("| Count | First Seen | Name | Weakness ID | Type | Severity |")
    a("| ---: | --- | --- | --- | --- | --- |")
    for wid in order:
        g = groups[wid]
        r = g["f"].get("ragnarok", {}) or {}
        a(
            f"| {g['count']} | {_esc(_fmt_date(g['first']))} | {_esc(r.get('title'))} "
            f"| {_esc(wid)} | {_esc(r.get('weaknessType'))} | {_sev_text(r)} |"
        )
    a("")

    a("### 2.2 Weakness Details")
    a("")
    for f in findings:
        r = f.get("ragnarok", {}) or {}
        locked = bool((f.get("metadata", {}) or {}).get("labels", {}).get("locked"))
        a(f"#### {_esc(r.get('weaknessId'))}: {_esc(r.get('title'))} — {_sev_text(r)}")
        a("")
        if locked:
            nxt = _NEXT_TIER.get(tier, "a higher tier")
            a(f"> _Available in {nxt}: evidence, impact and step-by-step fix._")
            a("")
            continue
        if r.get("description"):
            a(_esc_block(r["description"]))
            a("")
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
            a(
                f"**Affected asset.** `{_esc(asset)}` · IP `{_esc(t.get('ipAddress') or '—')}` · "
                f"{_esc(service)} · `{_esc(location)}`"
            )
            a("")
        # Proof (REAL-RR-02 / TIER-ALL-06) — evidence sentence + matched-at / method,
        # and the raw HTTP block (Valhalla). Rendered whenever ANY evidence field is
        # present, never gated solely on the summary.
        ev = f.get("evidence") or {}
        summary = ev.get("summary")
        matched = ev.get("matchedAt")
        extracted = ev.get("extractedResults") or []
        method = ev.get("assessmentMethod") or []
        http = ev.get("http") or []
        if summary or matched or extracted or method or http:
            if summary:
                a("**Evidence.** " + _esc_block(summary))
                a("")
            kv: list[str] = []
            if matched:
                kv.append(f"matched at: {matched}")
            if extracted:
                kv.append("extracted: " + "; ".join(str(x) for x in extracted))
            if method:
                kv.append("method: " + ", ".join(str(m) for m in method))
            if kv:
                a("> " + "  \n> ".join(_esc_inline(x) for x in kv))
                a("")
            if http:
                body = "\n".join(str(block)[:2000] for block in http)
                fence = _code_fence(body)
                a(fence)
                a(body)
                a(fence)
                a("")
        rem = f.get("remediation")
        if rem:
            if rem.get("solution"):
                a("**Mitigation.** " + _esc_block(rem["solution"]))
                a("")
            steps = rem.get("steps") or []
            if steps:  # steps render independently of the solution (VAL-MAP-03)
                for i, step in enumerate(steps, 1):
                    a(f"{i}. {_esc_block(step)}")
                a("")
            if rem.get("validation"):
                a("**How to validate.** " + _esc_block(rem["validation"]))
                a("")
            refs = rem.get("references") or []
            if refs:
                a("**References:** " + ", ".join(_ref_md(ref) for ref in refs))
                a("")
        # Owner is not paid detail — emit for every finding (MAP-OWNER-10).
        owner = r.get("suggestedOwner") or (rem or {}).get("suggestedOwner")
        if owner:
            a(f"**Suggested owner:** {_esc(owner)}")
            a("")

    # 3. Compliance Relevance (asgard/valhalla only — frameworks non-empty)
    if doc.get("frameworks"):
        a("## 3. Compliance Relevance")
        a("")
        for fw in doc["frameworks"]:
            a(
                f"- **{_esc(fw.get('name'))}** ({_esc(fw.get('id'))}) — {_esc(fw.get('mappingBasis'))}"
            )
        a("")

    # 4. Dark-Web Exposures
    dw = doc.get("darkWeb")
    if dw and (dw.get("exposures") or dw.get("summary")):
        # DES-ES-14 / TIER-ASG-03 — the Secret column is Full Surface only.
        show_secret = (tier or "").strip().lower() == "valhalla"
        a("## 4. Dark-Web Exposures")
        a("")
        s = dw.get("summary") or {}
        a(
            f"Monitored `{_esc(dw.get('query'))}` — "
            f"{s.get('accounts') or 0} account(s), {s.get('plaintext') or 0} plaintext, "
            f"{s.get('hashed') or 0} hashed."
        )
        a("")
        exposures = dw.get("exposures") or []
        if exposures:
            if show_secret:
                a("| Identity | Source | Kind | Secret (redacted) | Severity |")
                a("| --- | --- | --- | --- | --- |")
                for e in exposures:
                    a(
                        f"| {_esc(e.get('identity'))} | {_esc(e.get('source'))} | {_esc(e.get('secretKind'))} "
                        f"| `{_esc(e.get('secret'))}` | {_esc(e.get('severity'))} |"
                    )
            else:
                a("| Identity | Source | Kind | Severity |")
                a("| --- | --- | --- | --- |")
                for e in exposures:
                    a(
                        f"| {_esc(e.get('identity'))} | {_esc(e.get('source'))} | {_esc(e.get('secretKind'))} "
                        f"| {_esc(e.get('severity'))} |"
                    )
            a("")

    # 5. Appendix — Subdomains (valhalla)
    sd = doc.get("subdomains")
    if sd:
        a("## 5. Appendix — Assets & Subdomains")
        a("")
        a(f"{sd.get('discovered') or 0} subdomain(s) discovered for `{_esc(sd.get('target'))}`.")
        a("")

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
