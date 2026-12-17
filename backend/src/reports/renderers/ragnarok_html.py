"""Ragnarøk HTML documents (§2/§3) — Fix Actions, Executive Summary, Full Report.

Self-contained single-file HTML (inline CSS + inline SVG, no external JS/fonts
required) rendered from the tier-projected ragnarok document, so leak gating is
shared with every other format. ChromiumBackend turns the same HTML into the PDF,
so HTML and PDF are identical (§2.4). This is the functional first pass; §6.2
pixel-parity tuning against the reference PDFs is a later refinement.
"""

from __future__ import annotations

import html
import io
import logging
import math
import re
from typing import Any

from src.reports import ragnarok_mapping as rm
from src.reports.generators import ReportData
from src.reports.ragnarok_sections import (
    KIND_ASSETS_APPENDIX,
    KIND_ATTACK_SURFACE,
    KIND_COMPLIANCE,
    KIND_DARK_WEB,
    KIND_EXECUTIVE_SUMMARY,
    KIND_EXPOSED_IDENTITIES,
    KIND_FINDINGS,
    KIND_FIX_ACTIONS,
    KIND_FIX_PLAN_OWNER,
    KIND_HARDENING,
    KIND_METHODOLOGY,
    KIND_NO_FINDINGS,
    KIND_ROADMAP,
    KIND_TI_ASN,
    KIND_TI_DNS,
    KIND_TI_DOMAIN,
    KIND_TI_EMAIL_AUTH,
    KIND_TI_HEADERS,
    KIND_TI_PORTS,
    KIND_TI_TLS,
    KIND_TI_WEB_STACK,
    KIND_TOP_WEAKNESSES,
    KIND_UPSELL,
    KIND_WEAKNESS_DETAILS,
    KIND_WEAKNESS_SUMMARY,
    Section,
    build_sections,
)
from src.reports.renderers._redact import redact_internal_paths
from src.reports.renderers.ragnarok_css import build_css
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import _safe_url

ReportDocument = str  # "fix_actions" | "executive_summary" | "full_report"

_logger = logging.getLogger(__name__)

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


def _slug(value: Any) -> str:
    """A stable, ASCII anchor slug (F4.8) for ``id``/``href`` fragments."""
    s = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return s or "x"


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


def _ref_li(x: Any) -> str:
    """F4.9 — one reference as a bold link with a trailing external-link glyph (↗, which
    Inter carries, so no serif fallback). Plain text keeps the glyph off."""
    if isinstance(x, dict) and _safe_url(str(x.get("url") or "")):
        return f'<li><b>{_ref_html(x)} <span class="extlink">↗</span></b></li>'
    return f"<li><b>{_ref_html(x)}</b></li>"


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
    # FA-11 — severity, then riskScore descending, then the document's own order
    # (Python's sort is stable). No title tie-break, so the card order matches the
    # reference and every one of the nine files lists findings identically.
    return sorted(
        doc.get("findings", []) or [],
        key=lambda f: (
            _SEV_ORDER.get(str(f.get("ragnarok", {}).get("severity", "")).lower(), 9),
            -float(f.get("ragnarok", {}).get("riskScore") or 0),
        ),
    )


def _finding_visibility(f: dict[str, Any]) -> str:
    """Three-state projection label: ``full`` | ``short`` | ``locked`` (F2.9)."""
    return str(((f.get("metadata", {}) or {}).get("labels", {}) or {}).get("visibility") or "full")


def _fmt_date(iso: Any) -> str:
    """Format an ISO timestamp as the reference does: 'Nov 28, 2026, 5:29 PM UTC'."""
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


def _fmt_longdate(iso: Any) -> str:
    """F4.5 — the report date as '28 November 2026'. Em dash when unknown."""
    if not iso:
        return "—"
    try:
        from datetime import datetime

        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return str(iso)
    return f"{dt.day} {dt.strftime('%B')} {dt.year}"


def _fmt_duration(seconds: Any) -> str:
    """F4.5 — a scan duration as '3h 44m 27s' (leading zero units dropped, seconds
    always shown). Em dash when unknown."""
    try:
        total = int(seconds)
    except (TypeError, ValueError):
        return "—"
    if total < 0:
        return "—"
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    parts: list[str] = []
    if h:
        parts.append(f"{h}h")
    if m or h:
        parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts)


def _affected_table(target: dict[str, Any] | None, r: dict[str, Any]) -> str:
    """Affected Asset table (DES-FR-13): Asset · IP · Service · Location · Severity."""
    t = target or {}
    if not any(t.get(k) for k in ("host", "ipAddress", "url", "resource", "port")):
        return ""
    asset = t.get("host") or t.get("resource") or "—"
    ip = t.get("ipAddress") or "—"
    port = t.get("port")
    proto = (t.get("protocol") or "tcp").upper()
    service = f"{proto} / {port}" if port else "—"
    location = t.get("url") or t.get("resource") or "—"
    return (
        '<div class="block-label">Affected Asset</div>'
        '<table class="assets"><thead><tr><th>Asset</th><th>IP</th><th>Service</th>'
        "<th>Location</th><th>Severity</th></tr></thead><tbody>"
        f'<tr><td class="mono">{_e(asset)}</td><td class="mono">{_e(ip)}</td>'
        f'<td>{_e(service)}</td><td class="mono">{_e(location)}</td>'
        f"<td>{_pill(r)}</td></tr></tbody></table>"
    )


def _affected_bullet(target: dict[str, Any] | None) -> str:
    """F4.10 — the compact (Fix Actions) Affected Asset is a single bullet
    ``host (URL | PROTO / port)``, not the five-column table."""
    t = target or {}
    if not any(t.get(k) for k in ("host", "ipAddress", "url", "resource", "port")):
        return ""
    host = t.get("host") or t.get("resource") or t.get("ipAddress") or "—"
    url = t.get("url")
    port = t.get("port")
    proto = (t.get("protocol") or "tcp").upper()
    inner_parts: list[str] = []
    if url:
        inner_parts.append(f'<span class="mono">{_e(url)}</span>')
    if port:
        inner_parts.append(f"{_e(proto)} / {_e(port)}")
    inner = " | ".join(inner_parts)
    label = f"{_e(host)} ({inner})" if inner else _e(host)
    return (
        '<div class="block-label">Affected Asset</div>'
        f'<ul class="assetlist"><li>{label}</li></ul>'
    )


def _fmt_score(score: Any) -> str:
    """F4.9 — render a risk score as a whole number when it is integral (``9`` not
    ``9.0``), else one decimal. Non-numeric falls back to the raw value."""
    try:
        v = float(score)
    except (TypeError, ValueError):
        return str(score) if score is not None else ""
    return str(int(v)) if v == int(v) else f"{v:.1f}"


def _pill(r: dict[str, Any]) -> str:
    sev = str(r.get("severity", "info")).lower()
    score = r.get("riskScore")
    label = sev.upper() + (f" {_fmt_score(score)}" if score is not None else "")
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


#: Human label for the engagement type slug (``agent.assessmentType``). Falls back to
#: a title-cased form of the slug for any value not listed.
_ASSESSMENT_TYPE_LABELS: dict[str, str] = {
    "external-compliance-control-assessment": "External Compliance & Control Assessment",
    "external-security-assessment": "External Security Assessment",
}


def _assessment_type_label(slug: Any) -> str:
    s = str(slug or "").strip()
    if not s:
        return ""
    return _ASSESSMENT_TYPE_LABELS.get(s, s.replace("-", " ").replace("_", " ").title())


def _cover(doc: dict[str, Any], *, tier: str, document: str, brand: dict[str, Any]) -> str:
    report = doc.get("report", {}) or {}
    client = (report.get("client") or {}).get("name")
    # F4.4 — the cover drops the Client:/Domain:/Completed: labels. One assessment line
    # ({name} | {type label}), the client name and the formatted date stand on their own.
    type_label = _assessment_type_label((doc.get("agent") or {}).get("assessmentType"))
    assess_name = _e(report.get("assessmentName"))
    assess_line = (
        f"{assess_name} <span class='sep'>|</span> {_e(type_label)}" if type_label else assess_name
    )
    completed = _fmt_date(report.get("completedAt"))
    return f"""
<section class="cover">
  <div class="top">
    <div class="brand">{_e(brand.get('product'))}</div>
    <h1>External Security Assessment</h1>
    <div class="doc-sub">{_e(_DOC_TITLE.get(document, document))}</div>
    <div class="tier-badge">{_e(_TIER_BADGE.get(tier, tier.title()))}</div>
    <div class="meta">
      <div class="assess">{assess_line}</div>
      <div class="client">{_e(client)}</div>
      <div class="date">{_e(completed)}</div>
    </div>
  </div>
  <div class="bottom">
    <svg class="wave" aria-hidden="true" viewBox="0 0 600 400" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M0,74 C120,30 240,118 360,86 C480,54 540,96 600,78 L600,400 L0,400 Z" fill="rgba(212,204,252,0.16)"/>
      <path d="M0,132 C140,86 280,172 420,138 C500,118 560,150 600,138 L600,400 L0,400 Z" fill="rgba(168,85,247,0.18)"/>
      <path d="M0,196 C160,150 320,236 480,198 C540,184 580,206 600,198 L600,400 L0,400 Z" fill="rgba(98,71,193,0.30)"/>
      <path d="M0,262 C170,222 330,300 500,264 C550,254 580,268 600,262 L600,400 L0,400 Z" fill="rgba(44,45,132,0.55)"/>
      <path d="M0,322 C180,290 360,352 600,320 L600,400 L0,400 Z" fill="rgba(23,24,80,0.92)"/>
    </svg>
    <div class="content">
      <div class="logo">{_e(brand.get('company'))}</div>
      <div class="contact">{_contact_lines(brand)}</div>
      <div class="confidential">{_e(brand.get('confidentiality'))}</div>
    </div>
  </div>
</section>"""


#: F4.5 — small decorative KPI-tile glyphs (aria-hidden; the number/label carry the
#: meaning). Stroke uses currentColor so the tile accent styles them in one place.
def _kpi_icon(paths: str) -> str:
    return (
        '<svg class="ico" width="16" height="16" viewBox="0 0 24 24" fill="none" '
        'stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{paths}</svg>'
    )


_KPI_ICONS: dict[str, str] = {
    "findings": _kpi_icon('<path d="M8 6h10M8 12h10M8 18h10M4 6h.01M4 12h.01M4 18h.01"/>'),
    "alert": _kpi_icon('<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17h.01"/>'),
    "assets": _kpi_icon(
        '<rect x="3" y="4" width="18" height="7" rx="1.5"/>'
        '<rect x="3" y="13" width="18" height="7" rx="1.5"/>'
        '<path d="M7 7.5h.01M7 16.5h.01"/>'
    ),
    "identity": _kpi_icon('<circle cx="12" cy="8" r="3.5"/><path d="M5 20a7 7 0 0 1 14 0"/>'),
}


def _kpis(doc: dict[str, Any]) -> str:
    s = doc.get("summary", {}) or {}
    by = s.get("bySeverity", {}) or {}
    crit_high = int(by.get("critical", 0) or 0) + int(by.get("high", 0) or 0)
    # F3.5 — when the target was NOT monitored (darkWeb null) the Exposed Identities KPI
    # shows an em dash ("Not monitored"), never a misleading 0.
    if doc.get("darkWeb") is None:
        dwe: Any = "—"
        dwe_alert = False
    else:
        dwe = int(s.get("darkWebExposures", 0) or 0)
        dwe_alert = dwe > 0
    # Unknown host count renders as an em dash, never a misleading 0 (VAL-META-16).
    hosts = (doc.get("report", {}).get("scope", {}) or {}).get("hostsAssessed")
    # F4.5 — four borderless KPI tiles: icon + number (19pt/700) + sentence-case label;
    # red only when a number is > 0; an em dash for an unknown value.
    tiles = [
        ("findings", "Findings", s.get("total", 0), False),
        ("alert", "Critical + high", crit_high, crit_high > 0),
        ("assets", "Assets assessed", hosts if hosts is not None else "—", False),
        ("identity", "Exposed identities", dwe, dwe_alert),
    ]
    cells = "".join(
        f'<div class="kpi">{_KPI_ICONS.get(icon, "")}'
        f'<div class="n{" alert" if alert else ""}">{_e(n)}</div>'
        f'<div class="l">{_e(label)}</div></div>'
        for icon, label, n, alert in tiles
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
            f"{sev.title()} — {n}</div>"
        )
    grand = sum(int(by.get(k, 0) or 0) for k in ("critical", "high", "medium", "low", "info"))
    # F4.17 — the donut is informative (not decorative): expose the data to AT.
    aria = (
        f'role="img" aria-label="Findings by severity: {grand} total — '
        + ", ".join(
            f"{int(by.get(k, 0) or 0)} {k}" for k in ("critical", "high", "medium", "low", "info")
        )
        + '."'
    )
    svg = (
        f'<svg {aria} width="120" height="120" viewBox="0 0 120 120" xmlns="http://www.w3.org/2000/svg">'
        + "".join(segs)
        + f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" font-size="22" font-weight="800" '
        f'fill="#0f172a">{grand}</text>'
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


# Compact arc caption per level (the full label and the §4.4 sentence go in the
# paragraph); "No findings" would overflow the gauge text, so it reads "NONE".
_GAUGE_ARC: dict[str, str] = {
    "none": "NONE",
    "info": "INFO",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}


def _exposure_gauge(doc: dict[str, Any]) -> str:
    """Semicircle exposure gauge + deterministic level paragraph (§2.3.4 / §4.4).

    MAP-RISK-16 — level, fill and the sentence all come from
    ``ragnarok_mapping.exposure_level`` so a distinct 'No findings' state, one fill
    per label and the templated counts/top-category sentence stay in one place and
    match every other format.
    """
    exp = rm.exposure_level(doc.get("findings", []) or [])
    level = exp["level"]
    label = exp["label"]
    color = _SEV_COLORS.get(level, "#64748b")
    arc_word = _GAUGE_ARC.get(level, "LOW")
    # F4.5 — a 240° gauge (open at the bottom) drawn blue→purple→red; the value arc
    # sweeps proportional to the §4.4 exposure fill. The gradient is the reference's
    # #393a84 → #a855f7 → #b91c1c.
    fill = max(0.0, min(1.0, float(exp["fill"])))
    cx, cy, r = 60.0, 52.0, 44.0

    def _polar(angle: float) -> tuple[float, float]:  # clockwise from 12 o'clock
        a = math.radians(angle)
        return (cx + r * math.sin(a), cy - r * math.cos(a))

    x0, y0 = _polar(-120.0)
    x1, y1 = _polar(120.0)
    vx, vy = _polar(-120.0 + 240.0 * fill)
    vlarge = 1 if 240.0 * fill > 180.0 else 0
    svg = (
        f'<svg role="img" aria-label="Overall exposure level: {html.escape(label)}." '
        'width="150" height="105" viewBox="0 0 120 84" xmlns="http://www.w3.org/2000/svg">'
        '<defs><linearGradient id="rgnGauge" x1="0%" y1="0%" x2="100%" y2="0%">'
        '<stop offset="0%" stop-color="#393a84"/>'
        '<stop offset="50%" stop-color="#a855f7"/>'
        '<stop offset="100%" stop-color="#b91c1c"/></linearGradient></defs>'
        f'<path d="M {x0:.2f} {y0:.2f} A {r} {r} 0 1 1 {x1:.2f} {y1:.2f}" fill="none" '
        'stroke="#e9e7f3" stroke-width="11" stroke-linecap="round"/>'
        f'<path d="M {x0:.2f} {y0:.2f} A {r} {r} 0 {vlarge} 1 {vx:.2f} {vy:.2f}" fill="none" '
        'stroke="url(#rgnGauge)" stroke-width="11" stroke-linecap="round"/>'
        f'<text x="{cx:.0f}" y="{cy + 4:.0f}" text-anchor="middle" font-size="14" '
        f'font-weight="800" fill="{color}">{arc_word}</text>'
        "</svg>"
    )
    # F4.5 — the paragraphs sit to the LEFT of the dial, under a "Overall Exposure
    # Level: {Level}" heading.
    return (
        '<div class="gauge">'
        '<div class="gauge-text">'
        f'<div class="gauge-head">Overall Exposure Level: {html.escape(label)}</div>'
        f"<p>{html.escape(exp['summary'])}</p>"
        "</div>"
        f'<div class="gauge-dial">{svg}<div class="lvl">Exposure level</div></div>'
        "</div>"
    )


def _owner_table(doc: dict[str, Any], *, show_start: bool) -> str:
    buckets: dict[str, dict[str, int]] = {}
    # MAP-OWNER-10 / REAL-RR-11 — owner is NOT paid content: read it from the
    # top-level ragnarok.suggestedOwner (present for every visibility), falling back
    # to the gated remediation block only for backward compatibility. Every finding
    # has a category-derived owner, so there is no "Unassigned" row.
    tops: dict[str, tuple[tuple[int, float], str]] = {}
    for f in doc.get("findings", []) or []:
        r = f.get("ragnarok", {}) or {}
        owner = (
            r.get("suggestedOwner")
            or (f.get("remediation") or {}).get("suggestedOwner")
            or "Unassigned"
        )
        sev = str(r.get("severity", "info")).lower()
        b = buckets.setdefault(
            owner, dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
        )
        b[sev if sev in b else "info"] += 1
        key = (_SEV_ORDER.get(sev, 9), -float(r.get("riskScore") or 0))
        label = f"{r.get('weaknessId')}: {r.get('title')}"
        if owner not in tops or key < tops[owner][0]:
            tops[owner] = (key, label)
    if not buckets:
        return ""
    head = "<tr><th>Owner</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Info</th><th>Total</th>"
    head += "<th>Start with</th></tr>" if show_start else "</tr>"
    rows = []
    # F4.7 — rows sorted by (-crit, -high, -med, -low, -info, owner): the owner with the
    # most severe work rises to the top, ties broken alphabetically (not by raw total).
    for owner, b in sorted(
        buckets.items(),
        key=lambda kv: (
            -kv[1]["critical"],
            -kv[1]["high"],
            -kv[1]["medium"],
            -kv[1]["low"],
            -kv[1]["info"],
            kv[0],
        ),
    ):
        total = sum(b.values())
        # F4.7 — zeros muted; non-zero critical/high coloured (the "hot" cells).
        cells = "".join(
            f'<td class="{"z" if b[k] == 0 else ("hot" if k in ("critical", "high") else "")}">'
            f"{b[k]}</td>"
            for k in ("critical", "high", "medium", "low", "info")
        )
        # "Start with" names the owner's top finding (severity then risk), not a
        # severity word (REAL-RR-11).
        start = f"<td>{_e(tops[owner][1])}</td>" if show_start else ""
        rows.append(f"<tr><td>{_e(owner)}</td>{cells}<td><b>{total}</b></td>{start}</tr>")
    return f'<table class="owner-table"><thead>{head}</thead><tbody>{"".join(rows)}</tbody></table>'


def _finding_card(f: dict[str, Any], *, tier: str, compact: bool, crit_high_total: int = 0) -> str:
    r = f.get("ragnarok", {}) or {}
    locked = bool((f.get("metadata", {}) or {}).get("labels", {}).get("locked"))
    sev = str(r.get("severity", "info")).lower()
    variant = "compact" if compact else "full"
    anchor = f'id="wk-{_slug(r.get("weaknessId"))}" ' if r.get("weaknessId") else ""
    # F4.10 — the compact (Fix Actions) meta is {weaknessId} · {category}; the full
    # (Full Report) meta is {weaknessId} · {type label} · {category label}.
    if compact:
        meta = f'{_e(r.get("weaknessId"))} · {_e(r.get("category"))}'
    else:
        meta = f'{_e(r.get("weaknessId"))} · {_e(r.get("weaknessType"))} · {_e(r.get("category"))}'
    head = (
        f'<div class="fhead"><div><h3 class="ftitle">{_e(r.get("weaknessId"))}: '
        f'{_e(r.get("title"))}</h3>'
        f'<div class="fmeta">{meta}</div></div>'
        f"<div>{_pill(r)}</div></div>"
    )
    if locked:
        nxt = _NEXT_TIER.get(tier, "a higher tier")
        body = (
            f'<div class="locked">Available in {_e(nxt)}: evidence, impact and step-by-step fix.'
            f'<br/><span class="cta">Upgrade to see the full writeup →</span></div>'
        )
        return f'<div {anchor}class="finding {variant} sev-{_e(sev)}">{head}{body}</div>'

    parts = [head]
    # F4.9 — critical/high open with a lavender callout (one-sentence summary + the
    # remediation-share line); medium and below instead carry a compact chip row.
    if not compact:
        if sev in ("critical", "high"):
            lines = []
            if r.get("summary"):
                lines.append(f"<p>{_e(r.get('summary'))}</p>")
            if crit_high_total:
                pct = round(100 / crit_high_total)
                lines.append(
                    f"<p>Remediating this weakness would address {pct}% of critical and "
                    f"high severity findings.</p>"
                )
            if lines:
                parts.append(f'<div class="callout fcallout">{"".join(lines)}</div>')
        else:
            aa = r.get("affectedAssets")
            owner_chip = r.get("suggestedOwner") or (f.get("remediation") or {}).get(
                "suggestedOwner"
            )
            chips = [
                f'<span class="chip">Risk Score {_e(_fmt_score(r.get("riskScore")))}</span>',
                f'<span class="chip">Confidence {_e((r.get("confidence") or "—").title())}</span>',
                f'<span class="chip">Affected Assets {_e(aa if aa is not None else "—")}</span>',
            ]
            if owner_chip:
                chips.append(f'<span class="chip">Owner {_e(owner_chip)}</span>')
            parts.append(f'<div class="chips">{"".join(chips)}</div>')
    # F4.10 — the compact Fix Actions card has NO Details block (title + what to fix).
    if not compact and r.get("description"):
        parts.append(f'<div class="block-label">Details</div><p>{_e(r.get("description"))}</p>')
    # F4.9 — the impact paragraph follows the description inside Details (full cards only).
    if not compact and r.get("impact"):
        parts.append(f'<p class="impact">{_e(r.get("impact"))}</p>')
    rem = f.get("remediation") or {}
    if rem.get("solution"):
        parts.append(f'<div class="block-label">Mitigation</div><p>{_e(rem.get("solution"))}</p>')
    # F3.7 — step-by-step remediation is a Full Surface deliverable only. Continuous
    # (and below) show the solution ("Mitigation") but never numbered steps.
    steps = rem.get("steps") or []
    if steps and tier == "valhalla":  # steps render independently of the solution (VAL-MAP-03)
        lis = "".join(f"<li>{_e(s)}</li>" for s in steps)
        parts.append(f"<ol>{lis}</ol>")
    refs = rem.get("references") or []
    if refs:
        # F4.9 — references as a bulleted list of bold links with an external-link glyph.
        lis = "".join(_ref_li(x) for x in refs)
        parts.append(f'<div class="block-label">References</div><ul class="reflist">{lis}</ul>')
    # Affected Asset — after References, before Proof. F4.10: compact (Fix Actions)
    # renders a single bullet ``host (URL | PROTO / port)``; full renders the table.
    if compact:
        parts.append(_affected_bullet(f.get("target")))
    else:
        parts.append(_affected_table(f.get("target"), r))
    # Proof (REAL-RR-02 / TIER-ALL-06): evidence sentence + a mono key/value block
    # (matched at / extracted / method). Rendered whenever ANY evidence field is
    # present — never gated solely on the summary, and never the impact/description.
    ev = f.get("evidence") or {}
    summary = ev.get("summary")
    matched = ev.get("matchedAt")
    extracted = ev.get("extractedResults") or []
    method = ev.get("assessmentMethod") or []
    http = ev.get("http") or []
    proof_parts: list[str] = []
    # F4.9 — "Evidence against {url}" header (the URL the evidence was collected against;
    # NEVER the internal collector/tool name in f["source"], which must not leak).
    proof_url = matched or (f.get("target") or {}).get("url")
    if not compact and proof_url:
        proof_parts.append(
            f'<p class="evref">Evidence against <span class="mono">{_e(proof_url)}</span></p>'
        )
    # F4.10 — the compact Fix Actions card carries no Proof block at all.
    if not compact and summary:
        proof_parts.append(f"<p>{_e(summary)}</p>")
    if not compact:
        kv: list[str] = []
        if matched:
            kv.append(f"matched at: {matched}")
        if extracted:
            kv.append("extracted: " + "; ".join(str(x) for x in extracted))
        if method:
            kv.append("method: " + ", ".join(str(m) for m in method))
        if kv:
            proof_parts.append(f'<div class="proof">{_e(chr(10).join(kv))}</div>')
        # F5.1 / EXP-MD-14 — evidence.http is a list of {title, request, response,
        # timestamp} exchanges; render the request and response as SEPARATE fenced
        # blocks (the builder already truncates each body with ``[… truncated …]``).
        for ex in http:
            if not isinstance(ex, dict):
                continue
            title = ex.get("title")
            if title:
                proof_parts.append(f'<p class="evref">{_e(title)}</p>')
            for label, body in (("Request", ex.get("request")), ("Response", ex.get("response"))):
                if body:
                    proof_parts.append(
                        f'<div class="proof"><span class="block-label">{label}</span>'
                        f"\n{_e(body)}</div>"
                    )
    if proof_parts:
        parts.append('<div class="block-label">Proof</div>')
        parts.extend(proof_parts)
    # Per-card compliance chips (F3.4): ``{id} · {name}`` grouped by framework.
    # F4.10 — the compact Fix Actions card carries no compliance chips.
    fw = (f.get("classification", {}) or {}).get("frameworkMappings") or {}

    def _fw_chips(controls: list[dict[str, Any]]) -> str:
        return "".join(
            f'<span class="chip">{_e(c.get("id"))} · {_e(c.get("name"))}</span>'
            for c in controls
            if isinstance(c, dict) and c.get("id")
        )

    iso_chips = _fw_chips(fw.get("iso27001") or []) if not compact else ""
    soc_chips = _fw_chips(fw.get("soc2") or []) if not compact else ""
    if iso_chips or soc_chips:
        parts.append('<div class="block-label">Compliance Relevance</div>')
        if iso_chips:
            parts.append(f'<div class="chips">{iso_chips}</div>')
        if soc_chips:
            parts.append(f'<div class="chips">{soc_chips}</div>')
    # Suggested owner / How to validate the fix (TIER-ALL-06) — owner from the
    # top-level field so it shows even when the remediation block is gated out.
    owner = r.get("suggestedOwner") or rem.get("suggestedOwner")
    # F3.7 — "How to validate the fix" is a Full Surface deliverable only; the owner
    # is not paid detail and shows at every tier.
    # F4.10 — the owner/validate box is part of the compact Fix Actions card too.
    validation = rem.get("validation") if tier == "valhalla" else None
    if owner or validation:
        validation_cell = (
            f"<div><b>How to validate the fix</b><br/>{_e(validation)}</div>" if validation else ""
        )
        parts.append(
            '<div class="ownerbox">'
            f"<div><b>Suggested owner</b><br/>{_e(owner or '—')}</div>"
            f"{validation_cell}</div>"
        )
    return f'<div {anchor}class="finding {variant} sev-{_e(sev)}">{"".join(parts)}</div>'


def _short_finding_row(f: dict[str, Any]) -> str:
    """F3.7 — a Continuous medium/low/info finding as a compact row: pill, ID, title
    and a short description (no fix / proof / steps)."""
    r = f.get("ragnarok", {}) or {}
    sev = str(r.get("severity", "info")).lower()
    desc = r.get("description") or r.get("summary")
    body = (
        f'<div class="short-row sev-{_e(sev)}">{_pill(r)}'
        f'<b class="mono sid">{_e(r.get("weaknessId"))}</b>'
        f'<span class="stitle">{_e(r.get("title"))}</span>'
    )
    if desc:
        body += f'<div class="sdesc">{_e(desc)}</div>'
    return body + "</div>"


def _upgrade_cta(pricing_url: Any, text: str) -> str:
    """A CTA as a real link when a pricing URL is present, else a styled span (F3.7/F3.9)."""
    safe = _e(text)
    url = redact_internal_paths(str(pricing_url)) if pricing_url else ""
    if url and (url.startswith("https://") or url.startswith("http://")):
        return f'<a class="cta" href="{_e(url)}">{safe} →</a>'
    return f'<span class="cta">{safe} →</span>'


def _short_group_panel(sev: str, n: int, tier: str, pricing_url: Any) -> str:
    """The one lavender upsell panel that closes each Continuous short-findings group."""
    nxt = _NEXT_TIER.get(tier, "Full Surface")
    return (
        f'<div class="upsell">Available in {_e(nxt)}: what to fix and step-by-step '
        f"remediation for these {_e(n)} {_e(sev)} findings. "
        f'{_upgrade_cta(pricing_url, f"Upgrade to {nxt}")}</div>'
    )


#: F4.11 — a small padlock glyph for the Overview locked rows (inline SVG so no emoji
#: fallback font is embedded; stroke follows the row colour).
_LOCK_ICON = (
    '<svg class="lk-ico" width="11" height="11" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/>'
    '<path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>'
)


def _overview_unlock_wording(sev: str) -> str:
    """F4.11 — the per-severity Overview unlock promise. It never claims a tier gives
    something it does not: critical/high get evidence + what-to-fix in Continuous and
    step-by-step in Full Surface; medium and below only a short description in Continuous
    and the full writeup in Full Surface."""
    if sev in ("critical", "high"):
        return "Evidence and what to fix in Continuous. Step-by-step fix in Full Surface."
    return "Short description in Continuous. Full writeup in Full Surface."


def _locked_severity_table(sev: str, group: list[dict[str, Any]], next_tier: str) -> str:
    """F4.11 — one compact locked table for an Overview severity band: a coloured band
    header ``CRITICAL · 20``, the unlock wording, then a row per finding (lock glyph · ID
    · weakness · category · severity pill · "Unlocks in" chip)."""
    rows = []
    for f in group:
        r = f.get("ragnarok", {}) or {}
        rows.append(
            "<tr>"
            f'<td class="lk">{_LOCK_ICON}</td>'
            f'<td class="mono idcol">{_e(r.get("weaknessId"))}</td>'
            f'<td>{_e(r.get("title"))}</td>'
            f'<td>{_e(r.get("category"))}</td>'
            f"<td>{_pill(r)}</td>"
            f'<td><span class="chip">{_e(next_tier)}</span></td>'
            "</tr>"
        )
    # F4.8 — the band carries the severity anchor (first finding's id) so the Overview
    # Fix Actions TOC can link to it with the same wk-* scheme as the paid cards.
    first_wid = (group[0].get("ragnarok", {}) or {}).get("weaknessId") if group else None
    band_id = f'id="wk-{_slug(first_wid)}" ' if first_wid else ""
    return (
        f'<div class="lockgroup sev-{_e(sev)}">'
        f'<div {band_id}class="lockband sev-{_e(sev)}">{_e(sev.upper())} · {len(group)}</div>'
        f'<div class="lockwording">{_e(_overview_unlock_wording(sev))}</div>'
        '<table class="locktable"><thead><tr>'
        '<th class="lk" scope="col"><span class="vh">Locked</span></th>'
        '<th scope="col">ID</th><th scope="col">Weakness</th>'
        '<th scope="col">Category</th><th scope="col">Severity</th>'
        '<th scope="col">Unlocks in</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
    )


def _overview_findings(findings: list[dict[str, Any]]) -> str:
    """F4.11 — the Overview (free tier) Fix Actions body: one sample writeup (the teaser
    finding as a full card with a ribbon), then one compact locked table per severity,
    then a single upgrade panel. Keeps 55 findings to a handful of pages instead of a
    locked card each."""
    out: list[str] = []
    teaser = next((f for f in findings if _finding_visibility(f) == "full"), None)
    if teaser is not None:
        card = _finding_card(teaser, tier="midgard", compact=False)
        out.append(
            '<div class="sample-card">'
            '<div class="sample-ribbon">Sample writeup — included in Overview</div>'
            f"{card}</div>"
        )
    locked = [f for f in findings if _finding_visibility(f) == "locked"]
    by_sev: dict[str, list[dict[str, Any]]] = {}
    for f in locked:
        sev = str((f.get("ragnarok") or {}).get("severity", "info")).lower()
        by_sev.setdefault(sev, []).append(f)
    next_tier = _NEXT_TIER.get("midgard", "Continuous")
    for sev in ("critical", "high", "medium", "low", "info"):
        grp = by_sev.get(sev)
        if grp:
            out.append(_locked_severity_table(sev, grp, next_tier))
    # The single upgrade panel is the document-level KIND_UPSELL section (rendered after
    # this findings region), so this body does not add a second one.
    return "".join(out)


def _render_findings_region(
    findings: list[dict[str, Any]], tier: str, *, compact: bool, pricing_url: Any
) -> str:
    """Render the findings body: FULL/LOCKED findings as cards, and contiguous
    Continuous SHORT findings (medium/low/info) as compact rows closed by one upsell
    panel per severity group (F3.7). Findings arrive severity-sorted, so each
    severity's short findings form one contiguous block."""
    # F4.11 — the Overview (free) Fix Actions is a sample writeup + per-severity locked
    # tables + one upsell, never a locked card per finding.
    if tier == "midgard" and compact:
        return _overview_findings(findings)
    out: list[str] = []
    # F4.9 — the "address N% of critical and high" line divides by the number of
    # critical+high findings in this document.
    crit_high_total = sum(
        1
        for f in findings
        if str((f.get("ragnarok") or {}).get("severity", "")).lower() in ("critical", "high")
    )
    i, n = 0, len(findings)
    while i < n:
        f = findings[i]
        if _finding_visibility(f) == "short":
            sev = str(f.get("ragnarok", {}).get("severity", "info")).lower()
            group: list[dict[str, Any]] = []
            while (
                i < n
                and _finding_visibility(findings[i]) == "short"
                and str(findings[i].get("ragnarok", {}).get("severity", "info")).lower() == sev
            ):
                group.append(findings[i])
                i += 1
            out.append('<div class="short-group">')
            out.extend(_short_finding_row(g) for g in group)
            out.append(_short_group_panel(sev, len(group), tier, pricing_url))
            out.append("</div>")
        else:
            out.append(
                _finding_card(f, tier=tier, compact=compact, crit_high_total=crit_high_total)
            )
            i += 1
    return "".join(out)


def _weakness_summary_table(findings: list[dict[str, Any]]) -> str:
    # MAP-TIME-12 / REAL-RR-12 — one row per weakness id with a Count of affected
    # occurrences and the earliest First Seen; columns Count · First Seen · Name ·
    # Weakness ID · Type · Severity (reference order). The ID column never wraps.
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
    rows = ""
    for wid in order:
        g = groups[wid]
        r = g["f"].get("ragnarok", {}) or {}
        rows += (
            f"<tr><td>{g['count']}</td><td class='mono'>{_e(_fmt_date(g['first']))}</td>"
            f"<td>{_e(r.get('title'))}</td>"
            f"<td class='mono' style='white-space:nowrap'>{_e(wid)}</td>"
            f"<td>{_e(r.get('weaknessType'))}</td><td>{_pill(r)}</td></tr>"
        )
    return (
        '<table class="wsummary"><thead><tr><th>Count</th><th>First Seen</th><th>Name</th>'
        f"<th>Weakness ID</th><th>Type</th><th>Severity</th></tr></thead><tbody>{rows}</tbody></table>"
    )


_DARK_WEB_CALLOUT = (
    "Exposed credentials should be rotated and the affected accounts forced to "
    "re-authenticate. Monitoring is advisory: absence of a hit is not proof an identity "
    "is uncompromised."
)


def _dw_kpi_tiles(s: dict[str, Any]) -> str:
    """4 KPI tiles for the Dark-Web Exposures section. A value that was not determined
    renders as an em dash, never a fabricated 0."""

    def _tile(label: str, value: Any, *, alert: bool = False) -> str:
        shown = value if value is not None else "—"
        return (
            f'<div class="kpi"><div class="n{" alert" if alert else ""}">{_e(shown)}</div>'
            f'<div class="l">{_e(label)}</div></div>'
        )

    accounts = s.get("accounts")
    tiles = [
        _tile("Exposed Identities", accounts, alert=bool(accounts)),
        _tile("Sources", s.get("sources")),
        _tile("Plaintext", s.get("plaintext"), alert=bool(s.get("plaintext"))),
        _tile("Hashed", s.get("hashed")),
    ]
    return f'<div class="kpis">{"".join(tiles)}</div>'


def _pt_hashed_donut(plaintext: int, hashed: int) -> str:
    """A compact two-segment donut for the plaintext/hashed split (Exposed Identities)."""
    total = plaintext + hashed
    if total <= 0:
        return ""
    r, cx, cy, circ = 34, 48, 48, 2 * 3.14159 * 34
    pt_dash = (plaintext / total) * circ
    segs = (
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_SEV_COLORS["critical"]}" '
        f'stroke-width="13" stroke-dasharray="{pt_dash:.2f} {circ - pt_dash:.2f}" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_SEV_COLORS["low"]}" '
        f'stroke-width="13" stroke-dasharray="{circ - pt_dash:.2f} {pt_dash:.2f}" '
        f'stroke-dashoffset="{-pt_dash:.2f}" transform="rotate(-90 {cx} {cy})"/>'
    )
    svg = (
        f'<svg role="img" aria-label="Exposed secrets: {plaintext} plaintext, {hashed} hashed." '
        f'width="96" height="96" viewBox="0 0 96 96" xmlns="http://www.w3.org/2000/svg">{segs}</svg>'
    )
    legend = (
        f'<div class="legend"><div class="row"><span class="sw" style="background:{_SEV_COLORS["critical"]}"></span>'
        f"Plaintext — {plaintext}</div>"
        f'<div class="row"><span class="sw" style="background:{_SEV_COLORS["low"]}"></span>'
        f"Hashed — {hashed}</div></div>"
    )
    return f'<div class="charts"><div class="donut-wrap">{svg}</div>{legend}</div>'


def _dw_identity_sentence(s: dict[str, Any]) -> str:
    accounts = s.get("accounts") or 0
    sources = s.get("sources") or 0
    plaintext = s.get("plaintext") or 0
    hashed = s.get("hashed") or 0
    return (
        f"{_e(accounts)} exposed identit{'y' if accounts == 1 else 'ies'} observed across "
        f"{_e(sources)} source(s): {_e(plaintext)} with a plaintext secret, "
        f"{_e(hashed)} hashed."
    )


def _exposed_identities_body(doc: dict[str, Any]) -> str:
    """§1.3 Exposed Identities (Executive Summary): a templated sentence, the top-5
    identity rows and the plaintext/hashed donut. The full table lives in the Full
    Report's Dark-Web Exposures section."""
    dw = doc.get("darkWeb") or {}
    s = dw.get("summary") or {}
    parts = [
        f"<p>{_dw_identity_sentence(s)}</p>",
        _pt_hashed_donut(int(s.get("plaintext") or 0), int(s.get("hashed") or 0)),
    ]
    top = (dw.get("exposures") or [])[:5]
    if top:
        rows = "".join(
            f"<tr><td>{_e(e.get('identity') or '—')}</td><td>{_e(e.get('source') or '—')}</td>"
            f"<td>{_pill({'severity': e.get('severity')})}</td></tr>"
            for e in top
        )
        parts.append(
            "<table><thead><tr><th>Identity</th><th>Source</th><th>Severity</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>"
        )
    return "".join(parts)


def _dark_web_body(doc: dict[str, Any], *, tier: str) -> str:
    """Full Report Dark-Web Exposures: 4 KPI tiles, the full exposure table (ID ·
    Identity · Source · Date · [Secret] · Exposed · Severity) and a closing callout.
    The Secret (redacted) column is Full Surface only (DES-ES-14 / TIER-ASG-03)."""
    dw = doc.get("darkWeb") or {}
    show_secret = (tier or "").strip().lower() == "valhalla"
    s = dw.get("summary") or {}
    secret_head = "<th>Secret (redacted)</th>" if show_secret else ""
    rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(e.get('id') or '—')}</td>"
        f"<td>{_e(e.get('identity') or '—')}</td>"
        f"<td>{_e(e.get('source') or '—')}</td>"
        f"<td>{_e(e.get('breachedAt') or '—')}</td>"
        + (f"<td class='mono'>{_e(e.get('secret') or '—')}</td>" if show_secret else "")
        + f"<td>{_e(', '.join(str(x) for x in (e.get('exposed') or [])) or '—')}</td>"
        f"<td>{_pill({'severity': e.get('severity')})}</td>"
        "</tr>"
        for e in (dw.get("exposures") or [])
    )
    table = (
        "<table><thead><tr><th>ID</th><th>Identity</th><th>Source</th><th>Date</th>"
        f"{secret_head}<th>Exposed</th><th>Severity</th></tr></thead><tbody>{rows}</tbody></table>"
        if rows
        else "<p>No exposures were found for the monitored identities.</p>"
    )
    notes = [e.get("notes") for e in (dw.get("exposures") or []) if e.get("notes")]
    note_block = (
        f"<p class='muted'>{_e(' · '.join(str(n) for n in notes[:3]))}</p>" if notes else ""
    )
    return (
        f"<p>Monitored <span class='mono'>{_e(dw.get('query'))}</span>.</p>"
        f"{_dw_kpi_tiles(s)}{table}{note_block}"
        f"<div class='callout'>{_e(_DARK_WEB_CALLOUT)}</div>"
    )


_COMPLIANCE_INTRO = (
    "These mappings relate observed weaknesses to recognised control frameworks to "
    "support gap analysis. They are an external-assessment aid, not a certification or "
    "audit opinion."
)
_COMPLIANCE_DISCLAIMER = (
    "Mappings are indicative. A formal audit against the full control set — including "
    "organisational and physical controls not observable externally — is required for "
    "any attestation."
)


def _compliance_body(doc: dict[str, Any]) -> str:
    """Compliance Relevance (§3.4): intro, a per-framework h3 + Control/Name/Findings/
    Crit/High/Med table, and the disclaimer callout. Replaces the OWASP roll-up."""
    frameworks = doc.get("compliance") or []
    parts: list[str] = [f"<p>{_e(_COMPLIANCE_INTRO)}</p>"]
    for fw in frameworks:
        parts.append(f"<h3>{_e(fw.get('name'))}</h3>")
        parts.append(
            f"<p>{_e(fw.get('mappingBasis'))} · "
            f"{_e(fw.get('mappedFindings') or 0)} mapped finding(s)</p>"
        )
        controls = fw.get("controls") or []
        if controls:
            rows = "".join(
                f"<tr><td class='mono'>{_e(c.get('id'))}</td><td>{_e(c.get('name'))}</td>"
                f"<td>{_e(c.get('findings') or 0)}</td><td>{_e(c.get('critical') or 0)}</td>"
                f"<td>{_e(c.get('high') or 0)}</td><td>{_e(c.get('medium') or 0)}</td></tr>"
                for c in controls
            )
            parts.append(
                "<table><thead><tr><th>Control</th><th>Name</th><th>Findings</th>"
                f"<th>Crit</th><th>High</th><th>Med</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        else:
            parts.append("<p>No findings mapped to this framework.</p>")
    parts.append(f"<div class='callout'>{_e(_COMPLIANCE_DISCLAIMER)}</div>")
    return "".join(parts)


_ROADMAP_INTRO = (
    "A deterministic prioritisation of the findings into remediation horizons by severity "
    "and risk score. Owners are the suggested teams; adjust to your own structure."
)


def _roadmap_body(roadmap: dict[str, Any]) -> str:
    """Remediation Roadmap (§F3.6, Full Surface): Now / 30d / 90d buckets, each with its
    count, owners and ``{weaknessId}: {title}`` items."""
    buckets = (roadmap or {}).get("buckets") or []
    # F4.5 — the roadmap is the longest Executive-Summary section; the ``.roadmap``
    # wrapper tightens its list density so the three horizons stay within the page
    # budget without touching the SSIM-measured pages 1-2.
    parts: list[str] = [f'<div class="roadmap"><p>{_e(_ROADMAP_INTRO)}</p>']
    for b in buckets:
        owners = ", ".join(b.get("owners") or []) or "—"
        parts.append(
            f"<h3>{_e(b.get('label'))} <span class='chip'>{_e(b.get('count') or 0)}</span></h3>"
        )
        parts.append(f"<p><b>Owners:</b> {_e(owners)}</p>")
        items = b.get("items") or []
        parts.append(
            "<ul>"
            + "".join(
                f"<li><b class='mono'>{_e(i.get('weaknessId'))}:</b> {_e(i.get('title'))} "
                f"{_sev_pill_or_dash(i.get('severity'))}</li>"
                for i in items
            )
            + "</ul>"
        )
    parts.append("</div>")
    return "".join(parts)


_HARDENING_INTRO = (
    "An externally observable configuration review. Each area is rated from collected "
    "evidence; an area a source did not reach is marked Not assessed, never assumed secure."
)
#: CSS-class suffix per hardening status (status text itself is printed verbatim).
_HARDENING_STATUS_CLASS = {"pass": "ok", "weak": "warn", "fail": "bad"}


def _hardening_status_badge(status: Any) -> str:
    s = str(status or "").strip()
    cls = _HARDENING_STATUS_CLASS.get(s.lower(), "muted")
    return f"<span class='chip {cls}'>{_e(s or '—')}</span>"


def _hardening_body(hardening: dict[str, Any]) -> str:
    """Server Configuration Review (§F3.6, Full Surface): Area · Observation · Status ·
    Recommended setting · How to verify. Observation/verify are escaped (host-derived)."""
    rows = (hardening or {}).get("rows") or []
    if not rows:
        return "<p>Not assessed.</p>"
    body = "".join(
        "<tr>"
        f"<td>{_e(r.get('area'))}</td>"
        f"<td>{_e(r.get('observation'))}</td>"
        f"<td>{_hardening_status_badge(r.get('status'))}</td>"
        f"<td>{_e(r.get('recommended'))}</td>"
        f"<td class='mono'>{_e(r.get('verify'))}</td>"
        "</tr>"
        for r in rows
    )
    return (
        f"<p>{_e(_HARDENING_INTRO)}</p>"
        "<table><thead><tr><th>Area</th><th>Observation</th><th>Status</th>"
        f"<th>Recommended setting</th><th>How to verify</th></tr></thead><tbody>{body}</tbody></table>"
    )


def _upsell_body(upsell: dict[str, Any], pricing_url: Any) -> str:
    """Upgrade block (§F3.9): a lavender panel with 3–4 bullets and a CTA to the
    pricing page. The bullets are a static backend constant (no scan data), so nothing
    customer-identifying is escaped here beyond defence in depth."""
    upsell = upsell or {}
    nxt = upsell.get("nextTier") or "the next tier"
    bullets = "".join(f"<li>{_e(b)}</li>" for b in (upsell.get("bullets") or []))
    cta = _upgrade_cta(pricing_url, upsell.get("ctaText") or f"Upgrade to {nxt}")
    return (
        f'<div class="upsell"><p>Unlock more of this assessment with {_e(nxt)}:</p>'
        f"<ul>{bullets}</ul>{cta}</div>"
    )


def _methodology_body(m: dict[str, Any]) -> str:
    """Methodology & Disclaimer (§F3.10): paragraph, two-column techniques list, caveat,
    client/date disclaimer bullets and the ``{company} · Schema · {scanId}`` end mark."""
    m = m or {}
    techs = "".join(f"<li>{_e(t)}</li>" for t in m.get("techniques") or [])
    disclaimer = "".join(f"<li>{_e(d)}</li>" for d in m.get("disclaimer") or [])
    return (
        f"<p>{_e(m.get('paragraph'))}</p>"
        f"<h3>Techniques</h3><ul class='cols2'>{techs}</ul>"
        f"<p class='caveat'>{_e(m.get('caveat'))}</p>"
        f"<h3>Disclaimer</h3><ul>{disclaimer}</ul>"
        f"<p class='endmark mono'>{_e(m.get('endMark'))}</p>"
    )


def _exec_summary_body(doc: dict[str, Any], *, brand: dict[str, Any]) -> str:
    report = doc.get("report", {}) or {}
    scope = report.get("scope", {}) or {}
    s = doc.get("summary", {}) or {}
    hosts = scope.get("hostsAssessed")
    scan_id = (doc.get("methodology", {}) or {}).get("scanId")
    client = (report.get("client") or {}).get("name")
    # F4.5 — a 3×3 meta grid: Started · Completed · Duration / Initiated by · For client
    # · Domain / Hosts assessed · Scan ID · Report date. Domain and Scan ID are mono 700;
    # unknown values render an em dash, never a fabricated 0.
    cells = [
        ("Started", _fmt_date(report.get("startedAt")), ""),
        ("Completed", _fmt_date(report.get("completedAt")), ""),
        ("Duration", _fmt_duration(report.get("durationSeconds")), ""),
        ("Initiated by", _e(report.get("initiatedBy") or brand.get("company") or "—"), ""),
        ("For client", _e(client or "—"), ""),
        ("Domain", _e(scope.get("domain") or "—"), " mono700"),
        ("Hosts assessed", _e(hosts if hosts is not None else "—"), ""),
        ("Scan ID", _e(scan_id or "—"), " mono700"),
        ("Report date", _fmt_longdate(report.get("completedAt")), ""),
    ]
    meta_cells = "".join(
        f'<div><div class="k">{_e(k)}</div><div class="v{cls}">{v}</div></div>'
        for k, v, cls in cells
    )
    meta = f'<div class="card"><div class="meta-grid">{meta_cells}</div></div>'
    basis = (
        f'<div class="callout">{_e(s.get("assessmentBasis"))}</div>'
        if s.get("assessmentBasis")
        else ""
    )
    return f"{meta}{_kpis(doc)}{_exposure_gauge(doc)}{_donut(doc)}{basis}"


def _top_weaknesses_body(doc: dict[str, Any]) -> str:
    top5 = _sorted_findings(doc)[:5]
    return (
        "<ul>"
        + "".join(
            f'<li><b>{_e(f.get("ragnarok", {}).get("weaknessId"))}:</b> '
            f'{_e(f.get("ragnarok", {}).get("title"))} {_pill(f.get("ragnarok", {}))}</li>'
            for f in top5
        )
        + "</ul>"
    )


_ATTACK_SEV_COLS = ("critical", "high", "medium", "low", "info")


def _sev_pill_or_dash(sev: Any) -> str:
    return _pill({"severity": sev}) if sev else "—"


def _attack_surface_body(doc: dict[str, Any]) -> str:
    """Attack Surface (§3.3): apex chip + host grid + per-host severity table.

    Reads the pre-aggregated ``doc['attackSurface']`` (never re-derives from findings)
    so HTML, Markdown and JSON agree. A severity count of 0 in the matrix is a real tally
    (that host has none of that severity), not invented data."""
    asf = doc.get("attackSurface") or {}
    apex = asf.get("apex")
    hosts = asf.get("hosts") or []
    parts: list[str] = []
    sub_n = asf.get("subdomainsDiscovered")
    apex_line = f'Apex: <span class="chip mono">{_e(apex)}</span>' if apex else ""
    if sub_n is not None:
        apex_line += f" · {_e(sub_n)} subdomain(s) discovered"
    if apex_line:
        parts.append(f"<p>{apex_line}</p>")
    if not hosts:
        parts.append("<p>No finding was attributed to a specific host asset.</p>")
        return "".join(parts)
    grid = "".join(
        f'<span class="chip mono">{_e(h.get("host"))}</span> {_sev_pill_or_dash(h.get("maxSeverity"))} '
        for h in hosts
    )
    parts.append(f"<div>{grid}</div>")
    head = (
        "<tr><th>Host</th><th>IP</th><th>Crit</th><th>High</th><th>Med</th>"
        "<th>Low</th><th>Info</th><th>Max severity</th></tr>"
    )
    rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(h.get('host'))}</td>"
        f"<td class='mono'>{_e(h.get('ipAddress') or '—')}</td>"
        + "".join(
            f"<td>{_e((h.get('bySeverity') or {}).get(s) or 0)}</td>" for s in _ATTACK_SEV_COLS
        )
        + f"<td>{_sev_pill_or_dash(h.get('maxSeverity'))}</td>"
        "</tr>"
        for h in hosts
    )
    parts.append(f"<table><thead>{head}</thead><tbody>{rows}</tbody></table>")
    return "".join(parts)


def _assets_appendix_body(doc: dict[str, Any]) -> str:
    """Assets & Subdomains appendix (§3.3, Full Surface): host · IP · ports · findings ·
    max severity · source, over the aggregated attack-surface hosts."""
    sd = doc.get("subdomains") or {}
    asf = doc.get("attackSurface") or {}
    hosts = asf.get("hosts") or []
    discovered = sd.get("discovered")
    intro = (
        f"<p>{_e(discovered)} subdomain(s) discovered for "
        f"<span class='mono'>{_e(sd.get('target'))}</span>.</p>"
        if discovered is not None
        else ""
    )
    if not hosts:
        return intro or "<p>No assets enumerated.</p>"
    head = (
        "<tr><th>Host</th><th>IP</th><th>Ports / services</th><th>Findings</th>"
        "<th>Max severity</th><th>Tested</th><th>Source</th></tr>"
    )
    rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(h.get('host'))}</td>"
        f"<td class='mono'>{_e(h.get('ipAddress') or '—')}</td>"
        f"<td class='mono'>{_e(', '.join(h.get('ports') or []) or '—')}</td>"
        f"<td>{_e(h.get('findings') or 0)}</td>"
        f"<td>{_sev_pill_or_dash(h.get('maxSeverity'))}</td>"
        f"<td>{'Tested' if h.get('tested') else 'Discovered only'}</td>"
        f"<td>{_e(h.get('source') or '—')}</td>"
        "</tr>"
        for h in hosts
    )
    return f"{intro}<table><thead>{head}</thead><tbody>{rows}</tbody></table>"


# --- Target Intelligence child emitters (§3 / F3.2). Each receives the child section's
# payload (a sub-block of ``doc['argus']``). Sentinel strings ("Not collected" /
# "Not assessed") produced by the TI builders are printed verbatim — never invented, and
# never silently shown as ``0`` (FA-MD / "no invented data"). No collector/tool name is
# ever surfaced here: ``_provenance`` was already stripped by ``_public_argus``.
def _kv_table_html(pairs: list[tuple[str, Any]]) -> str:
    # Vertical key/value table: the <th> is a ROW header (scope="row"), not a column
    # header, so screen readers announce it as the label for the value to its right.
    rows = "".join(f'<tr><th scope="row">{_e(k)}</th><td>{_e(v)}</td></tr>' for k, v in pairs)
    return f"<table>{rows}</table>"


def _join_or_dash(values: Any) -> str:
    items = [str(v) for v in values if str(v or "").strip()] if isinstance(values, list) else []
    return ", ".join(items) if items else "—"


def _ti_domain_body(whois: Any) -> str:
    w = whois if isinstance(whois, dict) else {}
    return _kv_table_html(
        [
            ("Registrar", w.get("registrar")),
            ("Registrant org", w.get("registrant_org")),
            ("Created", w.get("created")),
            ("Expires", w.get("expires")),
            ("Name servers", _join_or_dash(w.get("name_servers"))),
        ]
    )


def _ti_dns_body(dns: Any) -> str:
    d = dns if isinstance(dns, dict) else {}
    return _kv_table_html(
        [
            ("Name servers", _join_or_dash(d.get("ns"))),
            ("Mail servers", _join_or_dash(d.get("mx"))),
            ("SOA primary NS", d.get("soa_primary_ns")),
        ]
    )


def _ti_email_auth_body(ea: Any) -> str:
    e = ea if isinstance(ea, dict) else {}
    return _kv_table_html(
        [
            ("DNSSEC", e.get("dnssec")),
            ("SPF", e.get("spf")),
            ("DMARC", e.get("dmarc")),
            ("DKIM", e.get("dkim")),
        ]
    )


def _ti_web_stack_body(tech: Any) -> str:
    techs = [str(t) for t in tech if str(t or "").strip()] if isinstance(tech, list) else []
    if not techs:
        return "<p>Not collected</p>"
    return "<ul>" + "".join(f"<li>{_e(t)}</li>" for t in techs) + "</ul>"


def _ti_asn_body(asn: Any) -> str:
    a = asn if isinstance(asn, dict) else {}
    return _kv_table_html(
        [
            ("ASN", a.get("asn")),
            ("Organization", a.get("org")),
        ]
    )


def _ti_ports_body(ports: Any) -> str:
    rows = [p for p in ports if isinstance(p, dict)] if isinstance(ports, list) else []
    if not rows:
        return "<p>Not collected</p>"
    body = "".join(
        f"<tr><td>{_e(r.get('port'))}</td><td>{_e(r.get('proto') or 'tcp')}</td>"
        f"<td>{_e(r.get('service') or '—')}</td></tr>"
        for r in rows
    )
    return (
        "<table><thead><tr><th>Port</th><th>Protocol</th><th>Service</th></tr></thead>"
        f"<tbody>{body}</tbody></table>"
    )


def _ti_tls_body(tls: Any) -> str:
    t = tls if isinstance(tls, dict) else {}
    parts: list[str] = []
    if t.get("summary"):
        parts.append(f"<p>{_e(t.get('summary'))}</p>")
    rows = [r for r in (t.get("rows") or []) if isinstance(r, dict)]
    if rows:
        body = "".join(
            f"<tr><td>{_e(r.get('check'))}</td><td>{_e(r.get('result'))}</td>"
            f"<td>{_e(r.get('status'))}</td><td>{_e(r.get('detail'))}</td></tr>"
            for r in rows
        )
        parts.append(
            "<table><thead><tr><th>Check</th><th>Result</th>"
            f"<th>Status</th><th>Detail</th></tr></thead><tbody>{body}</tbody></table>"
        )
    remediation = [x for x in (t.get("remediation") or []) if str(x or "").strip()]
    if remediation:
        parts.append("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in remediation) + "</ul>")
    return "".join(parts) or "<p>Not assessed</p>"


def _ti_header_status_label(r: dict[str, Any]) -> str:
    """Tri-state status cell: Present (with observed value) / Missing / Not assessed.

    Falls back to the legacy boolean ``present`` when no ``status`` field is set.
    """
    st = str(r.get("status") or ("present" if r.get("present") else "missing")).lower()
    if st == "present":
        obs = str(r.get("observed") or "").strip()
        return f"Present — {obs}" if obs and obs != "—" else "Present"
    if st == "not_assessed":
        return "Not assessed"
    return "Missing"


def _ti_headers_body(hdr: Any) -> str:
    h = hdr if isinstance(hdr, dict) else {}
    parts: list[str] = []
    if h.get("summary"):
        parts.append(f"<p>{_e(h.get('summary'))}</p>")
    rows = [r for r in (h.get("rows") or []) if isinstance(r, dict)]
    if rows:
        body = "".join(
            f"<tr><td>{_e(r.get('header'))}</td>"
            f"<td>{_e(_ti_header_status_label(r))}</td>"
            f"<td>{_e(r.get('recommended'))}</td></tr>"
            for r in rows
        )
        parts.append(
            "<table><thead><tr><th>Header</th><th>Status</th>"
            f"<th>Recommendation</th></tr></thead><tbody>{body}</tbody></table>"
        )
    return "".join(parts) or "<p>Not assessed</p>"


# Per-kind HTML body emitters (§3 / F3). _emit_body returns the section BODY only; the
# heading + derived number + the ``.section`` wrapper are added by _render_section_html,
# so no section number is written here (REAL-VAL-13 / VAL-MD-24).
def _no_findings_body(doc: dict[str, Any]) -> str:
    """F4.15 — the zero-finding callout + the assessment basis (never a 0 or an empty
    table). Shown in place of the owner table / weakness tables / finding details."""
    basis = (doc.get("summary", {}) or {}).get("assessmentBasis")
    basis_html = f'<p class="muted">{_e(basis)}</p>' if basis else ""
    return (
        '<div class="callout callout-clear">'
        "No weaknesses were identified in this assessment."
        "</div>"
        f"{basis_html}"
    )


def _emit_body(section: Section, doc: dict[str, Any], tier: str, brand: dict[str, Any]) -> str:
    kind = section.kind
    if kind == KIND_EXECUTIVE_SUMMARY:
        return _exec_summary_body(doc, brand=brand)
    if kind == KIND_NO_FINDINGS:
        return _no_findings_body(doc)
    if kind == KIND_FINDINGS and not (doc.get("findings") or []):
        # F4.15 — the Full Report keeps "2 Findings" with the callout when nothing was
        # found (the Weakness Summary/Details children were already dropped).
        return _no_findings_body(doc)
    if kind == KIND_TOP_WEAKNESSES:
        return _top_weaknesses_body(doc)
    if kind == KIND_FIX_PLAN_OWNER:
        return _owner_table(doc, show_start=(tier != "midgard"))
    if kind == KIND_FIX_ACTIONS:
        return _render_findings_region(
            _sorted_findings(doc), tier, compact=True, pricing_url=doc.get("pricingUrl")
        )
    if kind == KIND_ATTACK_SURFACE:
        return _attack_surface_body(doc)
    if kind == KIND_WEAKNESS_SUMMARY:
        return _weakness_summary_table(_sorted_findings(doc))
    if kind == KIND_WEAKNESS_DETAILS:
        return _render_findings_region(
            _sorted_findings(doc), tier, compact=False, pricing_url=doc.get("pricingUrl")
        )
    if kind == KIND_COMPLIANCE:
        return _compliance_body(doc)
    if kind == KIND_ROADMAP:
        return _roadmap_body(section.payload)
    if kind == KIND_HARDENING:
        return _hardening_body(section.payload)
    if kind == KIND_UPSELL:
        return _upsell_body(section.payload, doc.get("pricingUrl"))
    if kind == KIND_METHODOLOGY:
        return _methodology_body(section.payload)
    if kind == KIND_DARK_WEB:
        return _dark_web_body(doc, tier=tier)
    if kind == KIND_EXPOSED_IDENTITIES:
        return _exposed_identities_body(doc)
    if kind == KIND_ASSETS_APPENDIX:
        return _assets_appendix_body(doc)
    if kind == KIND_TI_DOMAIN:
        return _ti_domain_body(section.payload)
    if kind == KIND_TI_DNS:
        return _ti_dns_body(section.payload)
    if kind == KIND_TI_EMAIL_AUTH:
        return _ti_email_auth_body(section.payload)
    if kind == KIND_TI_WEB_STACK:
        return _ti_web_stack_body(section.payload)
    if kind == KIND_TI_ASN:
        return _ti_asn_body(section.payload)
    if kind == KIND_TI_PORTS:
        return _ti_ports_body(section.payload)
    if kind == KIND_TI_TLS:
        return _ti_tls_body(section.payload)
    if kind == KIND_TI_HEADERS:
        return _ti_headers_body(section.payload)
    # KIND_FINDINGS and KIND_TARGET_INTELLIGENCE are parent containers with no direct
    # body of their own — their children carry the content.
    return ""


def _section_anchor(section: Section) -> str:
    """F4.8 — a stable anchor id for a section/child so the TOC rows can link to it."""
    return f"sec-{_slug(section.number or section.title)}"


def _render_child_html(
    child: Section, doc: dict[str, Any], tier: str, brand: dict[str, Any]
) -> str:
    # F4.8 — the child heading carries its own anchor id for the TOC.
    return (
        f'<h3 id="{_section_anchor(child)}">{_e(child.label)}</h3>'
        f"{_emit_body(child, doc, tier, brand)}"
    )


def _render_section_html(
    section: Section, doc: dict[str, Any], tier: str, brand: dict[str, Any]
) -> str:
    # Top-level numbered heading keeps the styled .num span; an unnumbered heading (the
    # Executive Summary / Fix Actions documents) prints the bare title. F4.8 — every
    # section heading carries an anchor id so the TOC can link to it.
    anchor = _section_anchor(section)
    if section.number and "." not in section.number:
        head = (
            f'<h2 id="{anchor}"><span class="num">{_e(section.number)}.</span>'
            f"{_e(section.title)}</h2>"
        )
    else:
        head = f'<h2 id="{anchor}">{_e(section.title)}</h2>'
    body = _emit_body(section, doc, tier, brand)
    children = "".join(_render_child_html(c, doc, tier, brand) for c in section.children)
    return f'<div class="section">{head}{body}{children}</div>'


def _toc_entries(
    doc: dict[str, Any], document: str, sections: list[Section]
) -> list[dict[str, Any]]:
    """F4.8 — the table-of-contents rows for a document. Full Report lists its numbered
    sections (and numbered children); Fix Actions lists the severity bands in order. Each
    row carries an ``anchor`` (for the HTML link) and a ``token`` (a string unique to the
    target's heading/row, used to look its printed page up from pass-1 PDF)."""
    if document == "full_report":
        entries: list[dict[str, Any]] = []
        for s in sections:
            if not s.number:
                continue
            entries.append(
                {
                    "level": 1,
                    "number": s.number,
                    "label": s.title,
                    "anchor": _section_anchor(s),
                    "token": s.title,
                }
            )
            for c in s.children:
                if c.number:
                    entries.append(
                        {
                            "level": 2,
                            "number": c.number,
                            "label": c.title,
                            "anchor": _section_anchor(c),
                            "token": c.title,
                        }
                    )
        return entries
    if document == "fix_actions":
        entries = []
        seen: set[str] = set()
        for f in _sorted_findings(doc):
            sev = str((f.get("ragnarok") or {}).get("severity", "info")).lower()
            if sev in seen:
                continue
            wid = (f.get("ragnarok") or {}).get("weaknessId")
            if not wid:
                continue
            seen.add(sev)
            entries.append(
                {
                    "level": 1,
                    "number": None,
                    "label": sev.title(),
                    "anchor": f"wk-{_slug(wid)}",
                    "token": str(wid),
                }
            )
        return entries
    return []


def _toc_html(entries: list[dict[str, Any]], toc_pages: dict[str, int] | None) -> str:
    """F4.8 — the TOC block: linked rows with dotted leaders and a page number (filled
    from ``toc_pages`` on the second PDF pass; a placeholder dot otherwise)."""
    if not entries:
        return ""
    rows = []
    for e in entries:
        page = (toc_pages or {}).get(str(e.get("token")))
        pg = _e(page) if page is not None else "·"
        num = f'<span class="n">{_e(e["number"])}</span> ' if e.get("number") else ""
        rows.append(
            f'<li class="lvl{e["level"]}"><a href="#{_e(e["anchor"])}">'
            f'<span class="t">{num}{_e(e["label"])}</span>'
            f'<span class="ldr"></span><span class="pg">{pg}</span></a></li>'
        )
    return (
        '<nav class="toc-wrap" aria-label="Table of contents">'
        '<div class="toc-title">Contents</div>'
        f'<ol class="toc">{"".join(rows)}</ol></nav>'
    )


def _anchor_pages_from_pdf(pdf_bytes: bytes, tokens: list[str]) -> dict[str, int]:
    """F4.8 — map each TOC token to the printed page it lands on in a rendered PDF. Reads
    the Chromium-generated outline first (every heading → page; the cover is the single
    unnumbered page so the 0-based page index equals the printed footer number), then
    falls back to per-page text search for tokens with no outline entry (e.g. the Overview
    locked bands, which are not headings). Fail-safe: returns what it can resolve."""
    pages: dict[str, int] = {}
    if not tokens:
        return pages
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception:  # noqa: BLE001 — never let TOC numbering break a render
        return pages

    def _norm(s: str) -> str:
        return re.sub(r"\s+", "", s).lower()

    outline_map: list[tuple[str, int]] = []
    try:

        def _walk(items: Any) -> None:
            for it in items:
                if isinstance(it, list):
                    _walk(it)
                    continue
                try:
                    pg = reader.get_destination_page_number(it)
                except Exception:  # noqa: BLE001
                    continue
                outline_map.append((str(getattr(it, "title", "") or ""), int(pg)))

        _walk(reader.outline)
    except Exception:  # noqa: BLE001
        outline_map = []

    for tok in tokens:
        ntok = _norm(tok)
        hit = next((pg for (title, pg) in outline_map if ntok and ntok in _norm(title)), None)
        if hit is not None:
            pages[tok] = hit

    missing = [t for t in tokens if t not in pages]
    if missing:
        try:
            per_page = [
                (i, _norm(reader.pages[i].extract_text() or "")) for i in range(len(reader.pages))
            ]
        except Exception:  # noqa: BLE001
            per_page = []
        for tok in missing:
            ntok = _norm(tok)
            for i, txt in per_page:
                if ntok and ntok in txt:
                    pages[tok] = i
                    break
    return pages


def render_document_html(
    data: ReportData,
    *,
    tier: str,
    document: str,
    context: dict[str, Any] | None = None,
    toc_pages: dict[str, int] | None = None,
) -> str:
    """Render one self-contained HTML document for a tier-projected ReportData.

    ``toc_pages`` (F4.8) maps TOC tokens to printed page numbers; it fills the TOC on the
    second PDF pass. Omitted (HTML / first pass), the TOC rows show a placeholder dot."""
    tier = (tier or "midgard").strip().lower()
    document = (document or "full_report").strip().lower()
    brand = _brand_of(context)
    doc = build_ragnarok_json(data, tier=tier, context=context)
    sections = build_sections(doc, tier, document, context)
    toc = _toc_html(_toc_entries(doc, document, sections), toc_pages)
    body = toc + "".join(_render_section_html(s, doc, tier, brand) for s in sections)
    # F4.17 — accessibility: give every column header an explicit scope so the
    # PDF/outline a11y tree (and screen readers) associate columns correctly. The
    # column-header emitters write bare <th>…</th>; row-header cells already declare
    # scope="row" at the source, so the lookahead below leaves them untouched. The
    # regex is idempotent (skips any <th> that already carries a scope) and never
    # matches <thead>. Safe on `body` alone: base64 font data lives in <style>.
    body = re.sub(r"<th(?=[\s>])(?![^>]*\sscope=)", '<th scope="col"', body)
    meta_tags, title = _pdf_head_metadata(doc, document, brand)
    # F4.3 — no in-flow footer: the footer is the @page margin box (product by company ·
    # Confidential on the left, page number on the right), honoured by Chromium.
    # C-29 / F0.5 — redact any leaked internal storage key to its basename (parity
    # with every legacy client-facing renderer). CSS is static and path-free, so this
    # only ever shortens an internal object key that slipped into finding text.
    return redact_internal_paths(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_e(title)}</title>
{meta_tags}
<style>{_css(brand.get('footer'))}</style></head>
<body class="doc-{_slug(document)}">{_cover(doc, tier=tier, document=document, brand=brand)}
<main class="screen-wrap">{body}</main></body></html>""")


def _pdf_head_metadata(
    doc: dict[str, Any], document: str, brand: dict[str, Any]
) -> tuple[str, str]:
    """F4.14 — document <title> (incl. client) and the <meta> tags the PDF engines fold
    into PDF metadata: Author, Subject (description), Keywords and CreationDate
    (``dcterms.created``). Title: ``External Security Assessment — {Document} — {Client}``.
    """
    report = doc.get("report", {}) or {}
    client = (report.get("client") or {}).get("name") or ""
    domain = (report.get("scope") or {}).get("domain") or client
    doc_label = _DOC_TITLE.get(document, document)
    title = f"External Security Assessment — {doc_label}"
    if client:
        title = f"{title} — {client}"
    author = brand.get("company") or "Svalbard Security"
    subject = f"External security assessment of {domain} — {doc_label}".strip(" —")
    keywords = f"security assessment, external, {domain}, {doc_label}".strip(", ")
    created = report.get("completedAt") or ""
    tags = [
        f'<meta name="author" content="{_e(author)}"/>',
        f'<meta name="description" content="{_e(subject)}"/>',
        f'<meta name="keywords" content="{_e(keywords)}"/>',
        '<meta name="generator" content="Ragnarok"/>',
    ]
    if created:
        tags.append(f'<meta name="dcterms.created" content="{_e(created)}"/>')
    return "\n".join(tags), title


def _html_to_pdf_bytes(html_doc: str, *, document: str, tier: str, completed: str) -> bytes:
    """Render one HTML string to PDF bytes, preferring ChromiumBackend and falling back to
    WeasyPrint. Raises RuntimeError if no engine is available or every backend fails."""
    import tempfile
    from pathlib import Path as _Path

    from src.reports import pdf_backend as _pb

    backends = []
    if _pb.ChromiumBackend.is_available():
        backends.append(_pb.ChromiumBackend())
    if getattr(_pb, "WeasyPrintBackend", None) and _pb.WeasyPrintBackend.is_available():
        backends.append(_pb.WeasyPrintBackend())
    # C9 — final rung mirrors the legacy ``weasyprint → latex`` fallback chain
    # (see pdf_backend.get_active_backend) so a host that has neither Chromium
    # nor WeasyPrint (minimal CI / Windows runner without Cairo/Pango) but does
    # have ``latexmk`` still produces *a* PDF instead of a hard
    # PdfBackendUnavailable. There are no Ragnarok-specific LaTeX templates, so
    # LatexBackend takes its Phase-1 path (HTML → plain text → minimal preamble):
    # a legible, un-styled document, surfaced through the ``report_pdf_backend_
    # fallback`` warning below — not a styled report, but better than no artifact.
    if getattr(_pb, "LatexBackend", None) and _pb.LatexBackend.is_available():
        backends.append(_pb.LatexBackend())
    if not backends:
        raise _pb.PdfBackendUnavailable(
            "No PDF backend available (need chromium/playwright, WeasyPrint, or latexmk)"
        )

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
                # F4.14 — a WeasyPrint render means the preferred Chromium backend was
                # unavailable; it cannot emit a tagged/outlined PDF, so record the
                # fallback for operators watching PDF accessibility parity.
                if getattr(backend, "name", "") != "chromium":
                    _logger.warning(
                        "report_pdf_backend_fallback",
                        extra={
                            "event": "report_pdf_backend_fallback",
                            "backend": getattr(backend, "name", type(backend).__name__),
                            "document": document,
                            "tier": tier,
                        },
                    )
                return out.read_bytes()
        raise _pb.PdfBackendUnavailable(f"PDF render failed across backends: {last_err}")


def render_document_pdf(
    data: ReportData, *, tier: str, document: str, context: dict[str, Any] | None = None
) -> bytes:
    """Render a document to PDF bytes from the self-contained HTML.

    Prefers ChromiumBackend (full flex/grid/paged-media; baked into the backend
    image), falling back to WeasyPrint. Raises RuntimeError with a clear message
    if no PDF engine is available (e.g. a bare local venv) so callers can surface
    a 503 rather than a stack trace.

    F4.8 — a document with a table of contents renders twice: pass 1 lays the pages out
    (TOC page numbers are placeholders), pass 2 injects the real page numbers read from
    pass 1. Chromium has no ``target-counter()`` and JS is off in the PDF, so this is the
    only way to put live page numbers in the TOC. Documents without a TOC render once.
    """
    tier = (tier or "midgard").strip().lower()
    document = (document or "full_report").strip().lower()
    completed = ((context or {}).get("completedAt")) or (data.created_at or "")

    html_doc = render_document_html(data, tier=tier, document=document, context=context)
    pass1 = _html_to_pdf_bytes(html_doc, document=document, tier=tier, completed=str(completed))

    # F4.8 — second pass with live TOC page numbers, when the document has a TOC.
    doc = build_ragnarok_json(data, tier=tier, context=context)
    sections = build_sections(doc, tier, document, context)
    tokens = [str(e["token"]) for e in _toc_entries(doc, document, sections) if e.get("token")]
    if tokens:
        page_map = _anchor_pages_from_pdf(pass1, tokens)
        if page_map:
            html2 = render_document_html(
                data, tier=tier, document=document, context=context, toc_pages=page_map
            )
            try:
                return _html_to_pdf_bytes(
                    html2, document=document, tier=tier, completed=str(completed)
                )
            except Exception:  # noqa: BLE001 — never fail a render over TOC numbering
                _logger.warning(
                    "report_toc_second_pass_failed",
                    extra={"event": "report_toc_second_pass_failed", "document": document},
                )
    return pass1


__all__ = ["render_document_html", "render_document_pdf", "ReportDocument"]
