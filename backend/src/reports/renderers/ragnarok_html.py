"""Ragnarøk HTML documents (§2/§3) — Fix Actions, Executive Summary, Full Report.

Self-contained single-file HTML (inline CSS + inline SVG, no external JS/fonts
required) rendered from the tier-projected ragnarok document, so leak gating is
shared with every other format. ChromiumBackend turns the same HTML into the PDF,
so HTML and PDF are identical (§2.4). This is the functional first pass; §6.2
pixel-parity tuning against the reference PDFs is a later refinement.
"""

from __future__ import annotations

import html
from typing import Any

from src.reports.generators import ReportData
from src.reports.renderers._redact import redact_internal_paths
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import _safe_url

ReportDocument = str  # "fix_actions" | "executive_summary" | "full_report"

_TIER_BADGE = {"midgard": "Overview", "asgard": "Continuous", "valhalla": "Full Surface"}
_NEXT_TIER = {"midgard": "Continuous", "asgard": "Full Surface"}
_DOC_TITLE = {
    "fix_actions": "Fix Actions",
    "executive_summary": "Executive Summary",
    "full_report": "Full Report",
}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
_SEV_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#64748b",
}


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _ref_html(x: Any) -> str:
    """Render one reference as a link, but ONLY for http/https URLs (same allowlist
    as the Markdown renderer); anything else degrades to escaped plain text (XSS /
    unsafe-scheme defence, parity with ragnarok_md)."""
    if not isinstance(x, dict):
        return _e(x)
    url = str(x.get("url") or "")
    safe = _safe_url(url) if url else None
    label = _e(x.get("title") or url)
    return f'<a href="{_e(safe)}" rel="noopener noreferrer">{label}</a>' if safe else label


def _css(footer_text: str | None = None) -> str:
    """Inline stylesheet — packaged with the renderer so it can never be missing
    (see :mod:`src.reports.renderers.ragnarok_css`). ``footer_text`` carries the
    resolved brand footer into the ``@page`` print footer (F1.6)."""
    return build_css(footer_text)


def _brand_of(context: dict[str, Any] | None) -> dict[str, Any]:
    """Resolve the brand block from the renderer context, falling back to the
    configured defaults so no brand literal lives in this module (F1.6)."""
    brand = (context or {}).get("brand")
    if isinstance(brand, dict) and brand.get("product"):
        return brand
    from src.reports.ragnarok_context import report_brand

    return report_brand()


def _sorted_findings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        doc.get("findings", []) or [],
        key=lambda f: (
            _SEV_ORDER.get(str(f.get("ragnarok", {}).get("severity", "")).lower(), 9),
            -float(f.get("ragnarok", {}).get("riskScore") or 0),
            str(f.get("ragnarok", {}).get("title", "")),
        ),
    )


def _pill(r: dict[str, Any]) -> str:
    sev = str(r.get("severity", "info")).lower()
    score = r.get("riskScore")
    label = sev.upper() + (f" {score}" if score is not None else "")
    return f'<span class="pill {_e(sev)}">{_e(label)}</span>'


def _contact_lines(brand: dict[str, Any]) -> str:
    rows = [
        ("Website", brand.get("website")),
        ("Report", brand.get("productUrl")),
        ("Email", brand.get("email")),
        ("LinkedIn", brand.get("linkedin")),
        ("X", brand.get("x")),
        ("Instagram", brand.get("instagram")),
    ]
    return "<br/>".join(f"{_e(k)} · {_e(v)}" for k, v in rows if v)


def _cover(doc: dict[str, Any], *, tier: str, document: str, brand: dict[str, Any]) -> str:
    report = doc.get("report", {}) or {}
    scope = report.get("scope", {}) or {}
    client = (report.get("client") or {}).get("name")
    return f"""
<section class="cover">
  <div class="top">
    <div class="brand">{_e(brand.get('product'))}</div>
    <h1>External Security Assessment</h1>
    <div class="doc-sub">{_e(_DOC_TITLE.get(document, document))}</div>
    <div class="tier-badge">{_e(_TIER_BADGE.get(tier, tier.title()))}</div>
    <div class="meta">
      <div>{_e(report.get('assessmentName'))}</div>
      <div><b>Client:</b> {_e(client)}</div>
      <div><b>Domain:</b> {_e(scope.get('domain'))}</div>
      <div><b>Completed:</b> {_e(report.get('completedAt'))}</div>
    </div>
  </div>
  <div class="bottom">
    <svg class="wave" viewBox="0 0 600 400" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M0,120 C150,60 300,180 600,100 L600,400 L0,400 Z" fill="rgba(255,255,255,0.06)"/>
      <path d="M0,200 C180,140 360,260 600,180 L600,400 L0,400 Z" fill="rgba(255,255,255,0.05)"/>
    </svg>
    <div class="content">
      <div class="logo">{_e(brand.get('company'))}</div>
      <div class="contact">{_contact_lines(brand)}</div>
      <div class="confidential">{_e(brand.get('confidentiality'))}</div>
    </div>
  </div>
</section>"""


def _kpis(doc: dict[str, Any]) -> str:
    s = doc.get("summary", {}) or {}
    by = s.get("bySeverity", {}) or {}
    crit_high = int(by.get("critical", 0) or 0) + int(by.get("high", 0) or 0)
    dwe = int(s.get("darkWebExposures", 0) or 0)
    # Unknown host count renders as an em dash, never a misleading 0 (VAL-META-16).
    hosts = (doc.get("report", {}).get("scope", {}) or {}).get("hostsAssessed")
    tiles = [
        ("Findings", s.get("total", 0), False),
        ("Critical + High", crit_high, crit_high > 0),
        ("Assets Assessed", hosts if hosts is not None else "—", False),
        ("Exposed Identities", dwe, dwe > 0),
    ]
    cells = "".join(
        f'<div class="kpi"><div class="n{" alert" if alert else ""}">{_e(n)}</div>'
        f'<div class="l">{_e(label)}</div></div>'
        for label, n, alert in tiles
    )
    return f'<div class="kpis">{cells}</div>'


def _donut(doc: dict[str, Any]) -> str:
    by = (doc.get("summary", {}) or {}).get("bySeverity", {}) or {}
    total = sum(int(by.get(k, 0) or 0) for k in ("critical", "high", "medium", "low", "info")) or 1
    r, cx, cy, circ = 42, 60, 60, 2 * 3.14159 * 42
    offset = 0.0
    segs = []
    legend = []
    for sev in ("critical", "high", "medium", "low", "info"):
        n = int(by.get(sev, 0) or 0)
        frac = n / total
        dash = frac * circ
        segs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_SEV_COLORS[sev]}" '
            f'stroke-width="16" stroke-dasharray="{dash:.2f} {circ - dash:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash
        legend.append(
            f'<div class="row"><span class="sw" style="background:{_SEV_COLORS[sev]}"></span>'
            f'{sev.title()} — {n}</div>'
        )
    svg = (
        '<svg width="120" height="120" viewBox="0 0 120 120" xmlns="http://www.w3.org/2000/svg">'
        + "".join(segs)
        + f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" font-size="22" font-weight="800" '
        f'fill="#0f172a">{sum(int(by.get(k,0) or 0) for k in ("critical","high","medium","low","info"))}</text>'
        f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" font-size="8" fill="#94a3b8">FINDINGS</text></svg>'
    )
    return (
        f'<div class="charts"><div class="donut-wrap">{svg}</div>'
        f'<div class="legend">{"".join(legend)}</div>{_category_bars(doc)}</div>'
    )


def _category_bars(doc: dict[str, Any]) -> str:
    """Horizontal 'Findings by category' bar chart (§2.3.5), derived from findings."""
    counts: dict[str, int] = {}
    for f in doc.get("findings", []) or []:
        cat = str((f.get("ragnarok", {}) or {}).get("category") or "other")
        counts[cat] = counts.get(cat, 0) + 1
    if not counts:
        return ""
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:6]
    mx = max(c for _, c in top) or 1
    rows = "".join(
        f'<div class="bar-row"><span class="cat">{_e(cat)}</span>'
        f'<span class="bar-track"><span class="bar" style="width:{max(6, round(c / mx * 100))}%"></span></span>'
        f'<span class="cnt">{c}</span></div>'
        for cat, c in top
    )
    return f'<div class="bars">{rows}</div>'


def _exposure_gauge(doc: dict[str, Any]) -> str:
    """Semicircle exposure gauge + deterministic level paragraph (§2.3.4 / §4.4)."""
    by = (doc.get("summary", {}) or {}).get("bySeverity", {}) or {}
    order = ("critical", "high", "medium", "low", "info")
    level = next((s for s in order if int(by.get(s, 0) or 0) > 0), "info")
    crit_high = int(by.get("critical", 0) or 0) + int(by.get("high", 0) or 0)
    max_risk = max(
        [float((f.get("ragnarok", {}) or {}).get("riskScore") or 0) for f in doc.get("findings", []) or []]
        or [0.0]
    )
    if crit_high >= 10 or max_risk >= 9.5:
        level = order[max(0, order.index(level) - 1)]
    label = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "LOW"}[level]
    color = _SEV_COLORS.get(level, "#64748b")
    frac = {"critical": 1.0, "high": 0.72, "medium": 0.5, "low": 0.28, "info": 0.14}[level]
    val = frac * 157.08  # π·50 ≈ semicircle arc length
    svg = (
        '<svg width="132" height="74" viewBox="0 0 120 70" xmlns="http://www.w3.org/2000/svg">'
        '<path d="M10,60 A50,50 0 0 1 110,60" fill="none" stroke="#e2e8f0" stroke-width="12" stroke-linecap="round"/>'
        f'<path d="M10,60 A50,50 0 0 1 110,60" fill="none" stroke="{color}" stroke-width="12" '
        f'stroke-linecap="round" stroke-dasharray="{val:.1f} 999"/>'
        f'<text x="60" y="56" text-anchor="middle" font-size="15" font-weight="800" fill="{color}">{label}</text>'
        "</svg>"
    )
    return (
        f'<div class="gauge"><div style="text-align:center"><div>{svg}</div>'
        f'<div class="lvl">Exposure level</div></div>'
        f"<p>Overall exposure level: <b>{label}</b>. This reflects the highest-severity "
        f"weaknesses observed on the external attack surface and the concentration of "
        f"critical and high findings.</p></div>"
    )


def _owner_table(doc: dict[str, Any], *, show_start: bool) -> str:
    buckets: dict[str, dict[str, int]] = {}
    for f in doc.get("findings", []) or []:
        owner = (f.get("remediation") or {}).get("suggestedOwner") or "Unassigned"
        sev = str(f.get("ragnarok", {}).get("severity", "info")).lower()
        b = buckets.setdefault(owner, dict.fromkeys(("critical", "high", "medium", "low", "info"), 0))
        b[sev if sev in b else "info"] += 1
    if not buckets:
        return ""
    head = "<tr><th>Owner</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Info</th><th>Total</th>"
    head += "<th>Start with</th></tr>" if show_start else "</tr>"
    rows = []
    for owner, b in sorted(buckets.items(), key=lambda kv: -sum(kv[1].values())):
        total = sum(b.values())
        cells = "".join(
            f'<td class="{"z" if b[k]==0 else ""}">{b[k]}</td>'
            for k in ("critical", "high", "medium", "low", "info")
        )
        start = ""
        if show_start:
            top = "Critical" if b["critical"] else ("High" if b["high"] else "Medium")
            start = f"<td>{top}</td>"
        rows.append(f"<tr><td>{_e(owner)}</td>{cells}<td><b>{total}</b></td>{start}</tr>")
    return f'<table>{head}{"".join(rows)}</table>'


def _finding_card(f: dict[str, Any], *, tier: str, compact: bool) -> str:
    r = f.get("ragnarok", {}) or {}
    locked = bool((f.get("metadata", {}) or {}).get("labels", {}).get("locked"))
    sev = str(r.get("severity", "info")).lower()
    head = (
        f'<div class="fhead"><div><h3 class="ftitle">{_e(r.get("weaknessId"))}: '
        f'{_e(r.get("title"))}</h3>'
        f'<div class="fmeta">{_e(r.get("weaknessType"))} · {_e(r.get("category"))}</div></div>'
        f"<div>{_pill(r)}</div></div>"
    )
    if locked:
        nxt = _NEXT_TIER.get(tier, "a higher tier")
        body = (
            f'<div class="locked">Available in {_e(nxt)}: evidence, impact and step-by-step fix.'
            f'<br/><span class="cta">Upgrade to see the full writeup →</span></div>'
        )
        return f'<div class="finding sev-{_e(sev)}">{head}{body}</div>'

    parts = [head]
    if r.get("description"):
        parts.append(f'<div class="block-label">Details</div><p>{_e(r.get("description"))}</p>')
    rem = f.get("remediation") or {}
    if rem.get("solution"):
        parts.append(f'<div class="block-label">Mitigation</div><p>{_e(rem.get("solution"))}</p>')
        steps = rem.get("steps") or []
        if steps:
            lis = "".join(f"<li>{_e(s)}</li>" for s in steps)
            parts.append(f"<ol>{lis}</ol>")
    ev = f.get("evidence") or {}
    http = ev.get("http") or []
    if ev.get("summary") and not compact:
        parts.append(f'<div class="block-label">Proof</div><p>{_e(ev.get("summary"))}</p>')
        if http:
            body = "\n".join(str(b)[:1500] for b in http)
            parts.append(f'<div class="proof">{_e(body)}</div>')
    fw = (f.get("classification", {}) or {}).get("frameworkMappings") or {}
    chips = [f'<span class="chip">{_e(c.get("id"))}</span>' for c in (fw.get("iso27001") or []) + (fw.get("soc2") or [])]
    if chips:
        parts.append(f'<div class="block-label">Compliance Relevance</div><div class="chips">{"".join(chips)}</div>')
    refs = rem.get("references") or []
    if refs:
        links = ", ".join(_ref_html(x) for x in refs)
        parts.append(f'<div class="block-label">References</div><p>{links}</p>')
    return f'<div class="finding sev-{_e(sev)}">{"".join(parts)}</div>'


def _weakness_summary_table(findings: list[dict[str, Any]]) -> str:
    rows = "".join(
        f"<tr><td>{_pill(f.get('ragnarok', {}))}</td>"
        f"<td class='mono'>{_e(f.get('ragnarok', {}).get('weaknessId'))}</td>"
        f"<td>{_e(f.get('ragnarok', {}).get('weaknessType'))}</td>"
        f"<td>{_e(f.get('ragnarok', {}).get('title'))}</td></tr>"
        for f in findings
    )
    return f"<table><tr><th>Severity</th><th>Weakness ID</th><th>Type</th><th>Name</th></tr>{rows}</table>"


def _dark_web_section(doc: dict[str, Any], *, tier: str) -> str:
    dw = doc.get("darkWeb")
    if not dw or not (dw.get("exposures") or dw.get("summary")):
        return ""
    # DES-ES-14 / TIER-ASG-03 — the "Secret (redacted)" column is Full Surface only;
    # Continuous / Overview show identity + source + kind + severity, never a secret.
    show_secret = (tier or "").strip().lower() == "valhalla"
    s = dw.get("summary") or {}
    rows = "".join(
        f"<tr><td>{_e(e.get('identity'))}</td><td>{_e(e.get('source'))}</td>"
        f"<td>{_e(e.get('secretKind'))}</td>"
        + (f"<td class='mono'>{_e(e.get('secret'))}</td>" if show_secret else "")
        + f"<td>{_pill({'severity': e.get('severity'), 'riskScore': None})}</td></tr>"
        for e in (dw.get("exposures") or [])
    )
    secret_head = "<th>Secret (redacted)</th>" if show_secret else ""
    table = (
        f"<table><tr><th>Identity</th><th>Source</th><th>Kind</th>{secret_head}"
        f"<th>Severity</th></tr>{rows}</table>"
        if rows
        else ""
    )
    return (
        f'<div class="section"><h2><span class="num">5.</span>Dark-Web Exposures</h2>'
        f"<p>Monitored <span class='mono'>{_e(dw.get('query'))}</span> — "
        f"{_e(s.get('accounts') or 0)} account(s), {_e(s.get('plaintext') or 0)} plaintext, "
        f"{_e(s.get('hashed') or 0)} hashed.</p>{table}</div>"
    )


def _compliance_section(doc: dict[str, Any]) -> str:
    fws = doc.get("frameworks") or []
    if not fws:
        return ""
    items = "".join(
        f"<li><b>{_e(fw.get('name'))}</b> ({_e(fw.get('id'))}) — {_e(fw.get('mappingBasis'))}</li>"
        for fw in fws
    )
    return f'<div class="section"><h2><span class="num">4.</span>Compliance Relevance</h2><ul>{items}</ul></div>'


def _summary_section(doc: dict[str, Any], *, numbered: bool, brand: dict[str, Any]) -> str:
    report = doc.get("report", {}) or {}
    scope = report.get("scope", {}) or {}
    s = doc.get("summary", {}) or {}
    num = '<span class="num">1.</span>' if numbered else ""
    hosts = scope.get("hostsAssessed")
    meta = f"""
<div class="card"><div class="meta-grid">
  <div><div class="k">Completed</div><div class="v">{_e(report.get('completedAt'))}</div></div>
  <div><div class="k">Domain</div><div class="v">{_e(scope.get('domain'))}</div></div>
  <div><div class="k">Hosts assessed</div><div class="v">{_e(hosts if hosts is not None else '—')}</div></div>
  <div><div class="k">Initiated by</div><div class="v">{_e(report.get('initiatedBy') or brand.get('company'))}</div></div>
  <div><div class="k">Total findings</div><div class="v">{_e(s.get('total'))}</div></div>
  <div><div class="k">Schema</div><div class="v">{_e(doc.get('agent', {}).get('schemaVersion'))}</div></div>
</div></div>"""
    basis = f'<div class="callout">{_e(s.get("assessmentBasis"))}</div>' if s.get("assessmentBasis") else ""
    return (
        f'<div class="section"><h2>{num}Executive Summary</h2>'
        f"{meta}{_kpis(doc)}{_exposure_gauge(doc)}{_donut(doc)}{basis}</div>"
    )


def _render_executive_summary(doc: dict[str, Any], *, tier: str, brand: dict[str, Any]) -> str:
    top5 = _sorted_findings(doc)[:5]
    top_rows = "".join(
        f'<li><b>{_e(f.get("ragnarok", {}).get("weaknessId"))}:</b> '
        f'{_e(f.get("ragnarok", {}).get("title"))} {_pill(f.get("ragnarok", {}))}</li>'
        for f in top5
    )
    return (
        _summary_section(doc, numbered=True, brand=brand)
        + f'<div class="section"><h2><span class="num">2.</span>Top Weaknesses</h2><ul>{top_rows}</ul></div>'
        + _dark_web_section(doc, tier=tier)
        + '<div class="section"><h2><span class="num">3.</span>Fix Plan by Owner</h2>'
        + _owner_table(doc, show_start=(tier != "midgard"))
        + "</div>"
    )


def _render_fix_actions(
    doc: dict[str, Any], *, tier: str, brand: dict[str, Any]  # noqa: ARG001 — uniform dispatch; F3 uses brand
) -> str:
    findings = _sorted_findings(doc)
    cards = "".join(_finding_card(f, tier=tier, compact=True) for f in findings)
    return (
        '<div class="section"><h2><span class="num">1.</span>Fix Plan by Owner</h2>'
        + _owner_table(doc, show_start=(tier != "midgard"))
        + "</div>"
        + f'<div class="section"><h2><span class="num">2.</span>Fix Actions</h2>{cards}</div>'
    )


def _render_full_report(doc: dict[str, Any], *, tier: str, brand: dict[str, Any]) -> str:
    findings = _sorted_findings(doc)
    details = "".join(_finding_card(f, tier=tier, compact=False) for f in findings)
    out = [
        _summary_section(doc, numbered=True, brand=brand),
        '<div class="section"><h2><span class="num">2.</span>Findings</h2>',
        "<h3>2.1 Weakness Summary</h3>",
        _weakness_summary_table(findings),
        "<h3>2.2 Weakness Details</h3>",
        details,
        "</div>",
        _compliance_section(doc),
        _dark_web_section(doc, tier=tier),
    ]
    sd = doc.get("subdomains")
    if sd:
        out.append(
            f'<div class="section"><h2><span class="num">6.</span>Appendix — Assets &amp; Subdomains</h2>'
            f"<p>{_e(sd.get('discovered') or 0)} subdomain(s) discovered for "
            f"<span class='mono'>{_e(sd.get('target'))}</span>.</p></div>"
        )
    return "".join(out)


_DISPATCH = {
    "executive_summary": _render_executive_summary,
    "fix_actions": _render_fix_actions,
    "full_report": _render_full_report,
}


def render_document_html(
    data: ReportData, *, tier: str, document: str, context: dict[str, Any] | None = None
) -> str:
    """Render one self-contained HTML document for a tier-projected ReportData."""
    tier = (tier or "midgard").strip().lower()
    document = (document or "full_report").strip().lower()
    brand = _brand_of(context)
    doc = build_ragnarok_json(data, tier=tier, context=context)
    body = _DISPATCH.get(document, _render_full_report)(doc, tier=tier, brand=brand)
    title = f"External Security Assessment — {_DOC_TITLE.get(document, document)}"
    footer = (
        '<div class="doc-footer">'
        f"<span>{_e(brand.get('footer'))}</span>"
        f'<span>{_e(_DOC_TITLE.get(document, document))} · {_e(_TIER_BADGE.get(tier, tier.title()))}</span>'
        "</div>"
    )
    # C-29 / F0.5 — redact any leaked internal storage key to its basename (parity
    # with every legacy client-facing renderer). CSS is static and path-free, so this
    # only ever shortens an internal object key that slipped into finding text.
    return redact_internal_paths(
        f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_e(title)}</title>
<style>{_css(brand.get('footer'))}</style></head>
<body>{_cover(doc, tier=tier, document=document, brand=brand)}
<main class="screen-wrap">{body}{footer}</main></body></html>"""
    )


def render_document_pdf(
    data: ReportData, *, tier: str, document: str, context: dict[str, Any] | None = None
) -> bytes:
    """Render a document to PDF bytes from the self-contained HTML.

    Prefers ChromiumBackend (full flex/grid/paged-media; baked into the backend
    image), falling back to WeasyPrint. Raises RuntimeError with a clear message
    if no PDF engine is available (e.g. a bare local venv) so callers can surface
    a 503 rather than a stack trace.
    """
    import tempfile
    from pathlib import Path as _Path

    from src.reports import pdf_backend as _pb

    html_doc = render_document_html(data, tier=tier, document=document, context=context)
    completed = ((context or {}).get("completedAt")) or (data.created_at or "")

    backends = []
    if _pb.ChromiumBackend.is_available():
        backends.append(_pb.ChromiumBackend())
    if getattr(_pb, "WeasyPrintBackend", None) and _pb.WeasyPrintBackend.is_available():
        backends.append(_pb.WeasyPrintBackend())
    if not backends:
        raise RuntimeError("No PDF backend available (need chromium/playwright or WeasyPrint)")

    with tempfile.TemporaryDirectory() as td:
        out = _Path(td) / f"{document}.pdf"
        last_err: Exception | None = None
        for backend in backends:
            try:
                ok = backend.render(
                    html_content=html_doc,
                    output_path=out,
                    scan_completed_at=str(completed),
                    base_url=None,
                )
            except Exception as exc:  # noqa: BLE001 — try the next backend
                last_err = exc
                continue
            if ok and out.exists() and out.stat().st_size > 0:
                return out.read_bytes()
        raise RuntimeError(f"PDF render failed across backends: {last_err}")


__all__ = ["render_document_html", "render_document_pdf", "ReportDocument"]
