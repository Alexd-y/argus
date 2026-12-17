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
    KIND_ATTACK_SURFACE,
    KIND_COMPLIANCE,
    KIND_DARK_WEB,
    KIND_EXECUTIVE_SUMMARY,
    KIND_EXPOSED_IDENTITIES,
    KIND_FINDINGS,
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
    KIND_UPSELL,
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
            f"| {g['count']} | {_esc(_fmt_date(g['first']))} | {_esc_inline(r.get('title'))} "
            f"| {_esc(wid)} | {_esc_inline(r.get('weaknessType'))} | {_sev_text(r)} |"
        )
    out.append("")
    return out


def _md_finding_visibility(f: dict[str, Any]) -> str:
    return str(((f.get("metadata", {}) or {}).get("labels", {}) or {}).get("visibility") or "full")


def _md_short_finding_row(f: dict[str, Any]) -> list[str]:
    """F3.7 — a Continuous medium/low/info finding as a compact Markdown row."""
    r = f.get("ragnarok", {}) or {}
    desc = r.get("description") or r.get("summary")
    line = f"- {_sev_text(r)} **{_esc(r.get('weaknessId'))}** {_esc_inline(r.get('title'))}"
    out = [line]
    if desc:
        out.append(f"  {_esc_block(desc)}")
    return out


def _md_short_group_panel(sev: str, n: int, tier: str, pricing_url: Any) -> list[str]:
    nxt = _NEXT_TIER.get(tier, "Full Surface")
    safe = _safe_url(str(pricing_url)) if pricing_url else None
    label = f"Upgrade to {_esc_inline(nxt)}"
    cta = f"[{label}]({safe})" if safe else label
    return [
        "",
        f"> _Available in {_esc_inline(nxt)}: what to fix and step-by-step remediation "
        f"for these {n} {_esc_inline(sev)} findings._ {cta}",
        "",
    ]


def _md_weakness_details_body(doc: dict[str, Any], tier: str) -> list[str]:
    out: list[str] = []
    findings = _sorted_findings(doc)
    pricing_url = doc.get("pricingUrl")
    i, n = 0, len(findings)
    while i < n:
        f = findings[i]
        if _md_finding_visibility(f) == "short":
            sev = str(f.get("ragnarok", {}).get("severity", "info")).lower()
            group: list[dict[str, Any]] = []
            while (
                i < n
                and _md_finding_visibility(findings[i]) == "short"
                and str(findings[i].get("ragnarok", {}).get("severity", "info")).lower() == sev
            ):
                group.append(findings[i])
                i += 1
            for g in group:
                out.extend(_md_short_finding_row(g))
            out.extend(_md_short_group_panel(sev, len(group), tier, pricing_url))
        else:
            out.extend(_md_finding_detail(f, tier))
            i += 1
    return out


def _md_finding_detail(f: dict[str, Any], tier: str) -> list[str]:
    out: list[str] = []
    r = f.get("ragnarok", {}) or {}
    locked = bool((f.get("metadata", {}) or {}).get("labels", {}).get("locked"))
    out.append(f"#### {_esc(r.get('weaknessId'))}: {_esc_inline(r.get('title'))} — {_sev_text(r)}")
    out.append("")
    if locked:
        nxt = _NEXT_TIER.get(tier, "a higher tier")
        out.append(f"> _Available in {nxt}: evidence, impact and step-by-step fix._")
        out.append("")
        return out
    if r.get("description"):
        out.append(_esc_block(r["description"]))
        out.append("")
    # Affected Asset (DES-FR-13 / VAL-TGT-25).
    t = f.get("target") or {}
    if any(t.get(k) for k in ("host", "ipAddress", "url", "resource", "port")):
        asset = t.get("host") or t.get("resource") or "—"
        service = (
            f"{(t.get('protocol') or 'tcp').upper()} / {t.get('port')}" if t.get("port") else "—"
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
        # F5.1 / EXP-MD-14 — evidence.http is a list of {title, request, response,
        # timestamp} exchanges; fence the request and response SEPARATELY (the builder
        # already truncates each body with ``[… truncated …]``).
        for ex in http:
            if not isinstance(ex, dict):
                continue
            if ex.get("title"):
                out.append(f"_{_esc_inline(str(ex['title']))}_")
                out.append("")
            for label, raw_body in (
                ("Request", ex.get("request")),
                ("Response", ex.get("response")),
            ):
                if not raw_body:
                    continue
                out.append(f"**{label}.**")
                fence = _code_fence(str(raw_body))
                out.append(fence)
                out.append(str(raw_body))
                out.append(fence)
                out.append("")
    rem = f.get("remediation")
    if rem:
        if rem.get("solution"):
            out.append("**Mitigation.** " + _esc_block(rem["solution"]))
            out.append("")
        # F3.7 — step-by-step + validation are Full Surface deliverables only.
        steps = rem.get("steps") or []
        if steps and tier == "valhalla":  # steps render independently (VAL-MAP-03)
            for step_i, step in enumerate(steps, 1):
                out.append(f"{step_i}. {_esc_block(step)}")
            out.append("")
        if rem.get("validation") and tier == "valhalla":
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
    # Per-finding compliance mapping (F3.4) — ``{id} · {name}`` grouped by framework,
    # mirroring the HTML card chips so MD carries the same control relevance.
    fw = (f.get("classification") or {}).get("frameworkMappings") or {}
    iso = fw.get("iso27001") or []
    soc = fw.get("soc2") or []
    if iso or soc:

        def _ctrl_txt(controls: list[dict[str, Any]]) -> str:
            return "; ".join(
                f"{_esc(c.get('id'))} · {_esc(c.get('name'))}"
                for c in controls
                if isinstance(c, dict) and c.get("id")
            )

        pieces = []
        if iso:
            pieces.append(f"ISO/IEC 27001: {_ctrl_txt(iso)}")
        if soc:
            pieces.append(f"SOC 2: {_ctrl_txt(soc)}")
        out.append("**Compliance:** " + " · ".join(pieces))
        out.append("")
    return out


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


def _md_compliance_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Compliance Relevance (§3.4): intro, per-framework h3 + control table, disclaimer."""
    out: list[str] = [_esc_inline(_COMPLIANCE_INTRO), ""]
    for fw in doc.get("compliance") or []:
        out.append(f"### {_esc(fw.get('name'))}")
        out.append("")
        out.append(
            f"{_esc_inline(fw.get('mappingBasis'))} · {fw.get('mappedFindings') or 0} "
            "mapped finding(s)"
        )
        out.append("")
        controls = fw.get("controls") or []
        if controls:
            out.append("| Control | Name | Findings | Crit | High | Med |")
            out.append("| --- | --- | --- | --- | --- | --- |")
            for c in controls:
                out.append(
                    f"| {_esc(c.get('id'))} | {_esc(c.get('name'))} | {c.get('findings') or 0} "
                    f"| {c.get('critical') or 0} | {c.get('high') or 0} | {c.get('medium') or 0} |"
                )
        else:
            out.append("No findings mapped to this framework.")
        out.append("")
    out.append(f"> {_esc_inline(_COMPLIANCE_DISCLAIMER)}")
    out.append("")
    return out


_ROADMAP_INTRO = (
    "A deterministic prioritisation of the findings into remediation horizons by severity "
    "and risk score. Owners are the suggested teams; adjust to your own structure."
)


def _md_roadmap_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Remediation Roadmap (§F3.6): Now / 30d / 90d buckets with count, owners, items.

    weaknessId/title/owner are projected report data; escaped with ``_esc_inline``."""
    roadmap = doc.get("roadmap") or {}
    out: list[str] = [_esc_inline(_ROADMAP_INTRO), ""]
    for b in roadmap.get("buckets") or []:
        out.append(f"### {_esc_inline(b.get('label'))} ({b.get('count') or 0})")
        out.append("")
        owners = ", ".join(b.get("owners") or []) or "—"
        out.append(f"**Owners:** {_esc_inline(owners)}")
        out.append("")
        for i in b.get("items") or []:
            sev = i.get("severity")
            sev_txt = f" _({_esc_inline(sev)})_" if sev else ""
            out.append(
                f"- **{_esc_inline(i.get('weaknessId'))}:** {_esc_inline(i.get('title'))}{sev_txt}"
            )
        out.append("")
    return out


_HARDENING_INTRO = (
    "An externally observable configuration review. Each area is rated from collected "
    "evidence; an area a source did not reach is marked Not assessed, never assumed secure."
)


def _md_hardening_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Server Configuration Review (§F3.6): Area · Observation · Status · Recommended ·
    How to verify. Observation/verify are host-derived → escaped with ``_esc_inline``."""
    hardening = doc.get("hardening") or {}
    rows = hardening.get("rows") or []
    out: list[str] = [_esc_inline(_HARDENING_INTRO), ""]
    if not rows:
        out.append("Not assessed.")
        out.append("")
        return out
    out.append("| Area | Observation | Status | Recommended setting | How to verify |")
    out.append("| --- | --- | --- | --- | --- |")
    for r in rows:
        out.append(
            f"| {_esc_inline(r.get('area'))} | {_esc_inline(r.get('observation'))} "
            f"| {_esc_inline(r.get('status'))} | {_esc_inline(r.get('recommended'))} "
            f"| {_esc_inline(r.get('verify'))} |"
        )
    out.append("")
    return out


def _md_upsell_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Upgrade block (§F3.9): intro line, 3–4 bullets (static backend constant) and a
    CTA link to the pricing page."""
    upsell = doc.get("upsell") or {}
    nxt = upsell.get("nextTier") or "the next tier"
    safe = _safe_url(str(doc.get("pricingUrl"))) if doc.get("pricingUrl") else None
    label = upsell.get("ctaText") or f"Upgrade to {nxt}"
    out: list[str] = [f"Unlock more of this assessment with {_esc_inline(nxt)}:", ""]
    for b in upsell.get("bullets") or []:
        out.append(f"- {_esc_inline(b)}")
    out.append("")
    out.append(f"[{_esc_inline(label)}]({safe})" if safe else _esc_inline(label))
    out.append("")
    return out


def _md_methodology_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Methodology & Disclaimer (§F3.10): paragraph, techniques list, caveat, client/date
    disclaimer bullets and the end mark."""
    m = doc.get("methodology") or {}
    out: list[str] = [_esc_block(m.get("paragraph") or ""), ""]
    out.append("### Techniques")
    out.append("")
    for t in m.get("techniques") or []:
        out.append(f"- {_esc_inline(t)}")
    out.append("")
    out.append(_esc_block(m.get("caveat") or ""))
    out.append("")
    out.append("### Disclaimer")
    out.append("")
    for d in m.get("disclaimer") or []:
        out.append(f"- {_esc_inline(d)}")
    out.append("")
    out.append(f"_{_esc_inline(m.get('endMark') or '')}_")
    out.append("")
    return out


_DARK_WEB_CALLOUT = (
    "Exposed credentials should be rotated and the affected accounts forced to "
    "re-authenticate. Monitoring is advisory: absence of a hit is not proof an identity "
    "is uncompromised."
)


def _dw_identity_sentence(s: dict[str, Any]) -> str:
    accounts = s.get("accounts") or 0
    sources = s.get("sources") or 0
    plaintext = s.get("plaintext") or 0
    hashed = s.get("hashed") or 0
    return (
        f"{accounts} exposed identit{'y' if accounts == 1 else 'ies'} observed across "
        f"{sources} source(s): {plaintext} with a plaintext secret, {hashed} hashed."
    )


def _md_exposed_identities_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """§1.3 Exposed Identities (Executive Summary): sentence + top-5 identity rows."""
    dw = doc.get("darkWeb") or {}
    s = dw.get("summary") or {}
    out = [_dw_identity_sentence(s), ""]
    top = (dw.get("exposures") or [])[:5]
    if top:
        out.append("| Identity | Source | Severity |")
        out.append("| --- | --- | --- |")
        for e in top:
            out.append(
                f"| {_esc_inline(e.get('identity') or '—')} | {_esc_inline(e.get('source') or '—')} "
                f"| {_esc_inline(e.get('severity') or '—')} |"
            )
        out.append("")
    return out


def _md_dark_web_body(doc: dict[str, Any], tier: str) -> list[str]:
    """Full Report Dark-Web Exposures: KPI sentence + full table (ID · Identity · Source
    · Date · [Secret] · Exposed · Severity) + callout. Secret column is Full Surface
    only. Identity/source/secret are external data → escaped with ``_esc_inline``."""
    dw = doc.get("darkWeb") or {}
    show_secret = (tier or "").strip().lower() == "valhalla"
    s = dw.get("summary") or {}
    out = [
        f"Monitored {_esc_inline(dw.get('query'))} — " + _dw_identity_sentence(s),
        "",
    ]
    exposures = dw.get("exposures") or []
    if exposures:
        if show_secret:
            out.append("| ID | Identity | Source | Date | Secret (redacted) | Exposed | Severity |")
            out.append("| --- | --- | --- | --- | --- | --- | --- |")
        else:
            out.append("| ID | Identity | Source | Date | Exposed | Severity |")
            out.append("| --- | --- | --- | --- | --- | --- |")
        for e in exposures:
            exposed = ", ".join(str(x) for x in (e.get("exposed") or [])) or "—"
            cells = [
                _esc_inline(e.get("id") or "—"),
                _esc_inline(e.get("identity") or "—"),
                _esc_inline(e.get("source") or "—"),
                _esc_inline(e.get("breachedAt") or "—"),
            ]
            if show_secret:
                cells.append(_esc_inline(e.get("secret") or "—"))
            cells.append(_esc_inline(exposed))
            cells.append(_esc_inline(e.get("severity") or "—"))
            out.append("| " + " | ".join(cells) + " |")
        out.append("")
    else:
        out.append("No exposures were found for the monitored identities.")
        out.append("")
    notes = [e.get("notes") for e in exposures if e.get("notes")]
    if notes:
        out.append("_" + _esc_inline(" · ".join(str(n) for n in notes[:3])) + "_")
        out.append("")
    out.append(f"> {_esc_inline(_DARK_WEB_CALLOUT)}")
    out.append("")
    return out


_ATTACK_SEV_COLS = ("critical", "high", "medium", "low", "info")


def _md_attack_surface_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Attack Surface (§3.3): apex + per-host severity table, from the aggregated
    ``doc['attackSurface']``. Host/IP are target-derived, so escaped with ``_esc_inline``
    (markdown-injection defence); a 0 count is a real tally, not invented data."""
    asf = doc.get("attackSurface") or {}
    apex = asf.get("apex")
    hosts = asf.get("hosts") or []
    out: list[str] = []
    sub_n = asf.get("subdomainsDiscovered")
    apex_line = f"**Apex:** {_esc_inline(apex)}" if apex else ""
    if sub_n is not None:
        apex_line += f" · {_esc_inline(sub_n)} subdomain(s) discovered"
    if apex_line:
        out.extend([apex_line, ""])
    if not hosts:
        out.extend(["No finding was attributed to a specific host asset.", ""])
        return out
    out.append("| Host | IP | Crit | High | Med | Low | Info | Max severity |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for h in hosts:
        bs = h.get("bySeverity") or {}
        counts = " | ".join(str(bs.get(s) or 0) for s in _ATTACK_SEV_COLS)
        maxsev = h.get("maxSeverity")
        maxsev_txt = maxsev.upper() if maxsev else "—"
        out.append(
            f"| {_esc_inline(h.get('host'))} | {_esc_inline(h.get('ipAddress') or '—')} "
            f"| {counts} | {maxsev_txt} |"
        )
    out.append("")
    return out


def _md_assets_appendix_body(doc: dict[str, Any], tier: str) -> list[str]:  # noqa: ARG001
    """Assets & Subdomains appendix (§3.3): host · IP · ports · findings · max severity ·
    source over the aggregated attack-surface hosts."""
    sd = doc.get("subdomains") or {}
    asf = doc.get("attackSurface") or {}
    hosts = asf.get("hosts") or []
    out: list[str] = []
    discovered = sd.get("discovered")
    if discovered is not None:
        out.extend(
            [
                f"{_esc_inline(discovered)} subdomain(s) discovered for "
                f"{_esc_inline(sd.get('target'))}.",
                "",
            ]
        )
    if not hosts:
        return out or ["No assets enumerated.", ""]
    out.append("| Host | IP | Ports / services | Findings | Max severity | Tested | Source |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    for h in hosts:
        ports = ", ".join(str(p) for p in (h.get("ports") or [])) or "—"
        maxsev = h.get("maxSeverity")
        maxsev_txt = maxsev.upper() if maxsev else "—"
        tested_txt = "Tested" if h.get("tested") else "Discovered only"
        out.append(
            f"| {_esc_inline(h.get('host'))} | {_esc_inline(h.get('ipAddress') or '—')} "
            f"| {_esc_inline(ports)} | {h.get('findings') or 0} | {maxsev_txt} "
            f"| {tested_txt} | {_esc_inline(h.get('source') or '—')} |"
        )
    out.append("")
    return out


# --- Target Intelligence child emitters (§3 / F3.2). Each receives the child section's
# payload (a sub-block of ``doc['argus']``). Sentinel strings ("Not collected" /
# "Not assessed") are printed verbatim — never invented, never coerced to ``0``. The
# ``_provenance`` block / collector names were already stripped upstream by
# ``_public_argus`` and never reach here. HTML and MD render from the same payload.
def _md_join_or_dash(values: Any) -> str:
    items = [str(v) for v in values if str(v or "").strip()] if isinstance(values, list) else []
    # Target-derived values (DNS names, registrar strings, SPF/DMARC records, tech
    # banners) are attacker-influenceable, so escape the FULL inline-Markdown control set
    # (links/images/emphasis/pipes), not just the pipe — otherwise a crafted record could
    # inject a clickable link into the customer's report (markdown-injection).
    return _esc_inline(", ".join(items)) if items else "—"


def _md_kv_table(pairs: list[tuple[str, Any]]) -> list[str]:
    out = ["| Field | Value |", "| --- | --- |"]
    out.extend(f"| {_esc_inline(k)} | {_esc_inline(v)} |" for k, v in pairs)
    out.append("")
    return out


def _md_ti_domain_body(whois: Any) -> list[str]:
    w = whois if isinstance(whois, dict) else {}
    return _md_kv_table(
        [
            ("Registrar", w.get("registrar")),
            ("Registrant org", w.get("registrant_org")),
            ("Created", w.get("created")),
            ("Expires", w.get("expires")),
            ("Name servers", _md_join_or_dash(w.get("name_servers"))),
        ]
    )


def _md_ti_dns_body(dns: Any) -> list[str]:
    d = dns if isinstance(dns, dict) else {}
    return _md_kv_table(
        [
            ("Name servers", _md_join_or_dash(d.get("ns"))),
            ("Mail servers", _md_join_or_dash(d.get("mx"))),
            ("SOA primary NS", d.get("soa_primary_ns")),
        ]
    )


def _md_ti_email_auth_body(ea: Any) -> list[str]:
    e = ea if isinstance(ea, dict) else {}
    return _md_kv_table(
        [
            ("DNSSEC", e.get("dnssec")),
            ("SPF", e.get("spf")),
            ("DMARC", e.get("dmarc")),
            ("DKIM", e.get("dkim")),
        ]
    )


def _md_ti_web_stack_body(tech: Any) -> list[str]:
    techs = [str(t) for t in tech if str(t or "").strip()] if isinstance(tech, list) else []
    if not techs:
        return ["Not collected", ""]
    return [*(f"- {_esc_inline(t)}" for t in techs), ""]


def _md_ti_asn_body(asn: Any) -> list[str]:
    a = asn if isinstance(asn, dict) else {}
    return _md_kv_table(
        [
            ("ASN", a.get("asn")),
            ("Organization", a.get("org")),
        ]
    )


def _md_ti_ports_body(ports: Any) -> list[str]:
    rows = [p for p in ports if isinstance(p, dict)] if isinstance(ports, list) else []
    if not rows:
        return ["Not collected", ""]
    out = ["| Port | Protocol | Service |", "| --- | --- | --- |"]
    for r in rows:
        port = _esc_inline(r.get("port"))
        proto = _esc_inline(r.get("proto") or "tcp")
        service = _esc_inline(r.get("service") or "—")
        out.append(f"| {port} | {proto} | {service} |")
    out.append("")
    return out


def _md_ti_tls_body(tls: Any) -> list[str]:
    t = tls if isinstance(tls, dict) else {}
    out: list[str] = []
    if t.get("summary"):
        out.extend([_esc_inline(t.get("summary")), ""])
    rows = [r for r in (t.get("rows") or []) if isinstance(r, dict)]
    if rows:
        out.append("| Check | Result | Status | Detail |")
        out.append("| --- | --- | --- | --- |")
        for r in rows:
            out.append(
                f"| {_esc_inline(r.get('check'))} | {_esc_inline(r.get('result'))} "
                f"| {_esc_inline(r.get('status'))} | {_esc_inline(r.get('detail'))} |"
            )
        out.append("")
    remediation = [x for x in (t.get("remediation") or []) if str(x or "").strip()]
    if remediation:
        out.extend(f"- {_esc_inline(x)}" for x in remediation)
        out.append("")
    return out or ["Not assessed", ""]


def _md_ti_headers_body(hdr: Any) -> list[str]:
    h = hdr if isinstance(hdr, dict) else {}
    out: list[str] = []
    if h.get("summary"):
        out.extend([_esc_inline(h.get("summary")), ""])
    rows = [r for r in (h.get("rows") or []) if isinstance(r, dict)]
    if rows:
        out.append("| Header | Status | Recommendation |")
        out.append("| --- | --- | --- |")
        for r in rows:
            st = str(r.get("status") or ("present" if r.get("present") else "missing")).lower()
            if st == "present":
                obs = str(r.get("observed") or "").strip()
                status = f"Present — {obs}" if obs and obs != "—" else "Present"
            elif st == "not_assessed":
                status = "Not assessed"
            else:
                status = "Missing"
            out.append(
                f"| {_esc_inline(r.get('header'))} | {_esc_inline(status)} | {_esc_inline(r.get('recommended'))} |"
            )
        out.append("")
    return out or ["Not assessed", ""]


def _md_no_findings_body(doc: dict[str, Any]) -> list[str]:
    """F4.15 — the zero-finding callout + assessment basis, mirroring the HTML."""
    out = ["> No weaknesses were identified in this assessment.", ""]
    basis = (doc.get("summary", {}) or {}).get("assessmentBasis")
    if basis:
        out.extend([_esc_block(str(basis)), ""])
    return out


def _md_emit_body(section: Section, doc: dict[str, Any], tier: str) -> list[str]:
    kind = section.kind
    if kind == KIND_EXECUTIVE_SUMMARY:
        return _md_exec_summary_body(doc, tier)
    if kind == KIND_NO_FINDINGS:
        return _md_no_findings_body(doc)
    if kind == KIND_FINDINGS and not (doc.get("findings") or []):
        return _md_no_findings_body(doc)
    if kind == KIND_ATTACK_SURFACE:
        return _md_attack_surface_body(doc, tier)
    if kind == KIND_WEAKNESS_SUMMARY:
        return _md_weakness_summary_body(doc, tier)
    if kind == KIND_WEAKNESS_DETAILS:
        return _md_weakness_details_body(doc, tier)
    if kind == KIND_COMPLIANCE:
        return _md_compliance_body(doc, tier)
    if kind == KIND_ROADMAP:
        return _md_roadmap_body(doc, tier)
    if kind == KIND_HARDENING:
        return _md_hardening_body(doc, tier)
    if kind == KIND_UPSELL:
        return _md_upsell_body(doc, tier)
    if kind == KIND_METHODOLOGY:
        return _md_methodology_body(doc, tier)
    if kind == KIND_DARK_WEB:
        return _md_dark_web_body(doc, tier)
    if kind == KIND_EXPOSED_IDENTITIES:
        return _md_exposed_identities_body(doc, tier)
    if kind == KIND_ASSETS_APPENDIX:
        return _md_assets_appendix_body(doc, tier)
    if kind == KIND_TI_DOMAIN:
        return _md_ti_domain_body(section.payload)
    if kind == KIND_TI_DNS:
        return _md_ti_dns_body(section.payload)
    if kind == KIND_TI_EMAIL_AUTH:
        return _md_ti_email_auth_body(section.payload)
    if kind == KIND_TI_WEB_STACK:
        return _md_ti_web_stack_body(section.payload)
    if kind == KIND_TI_ASN:
        return _md_ti_asn_body(section.payload)
    if kind == KIND_TI_PORTS:
        return _md_ti_ports_body(section.payload)
    if kind == KIND_TI_TLS:
        return _md_ti_tls_body(section.payload)
    if kind == KIND_TI_HEADERS:
        return _md_ti_headers_body(section.payload)
    return []  # findings / target-intelligence container; its children carry the content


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


#: EXP-MD-15 — inline control characters backslash-escaped in a prose block so
#: scanned-target text can never inject emphasis, code, links or images. Angle
#: brackets are entity-escaped (``&lt;``/``&gt;``) just above.
_MD_BLOCK_INLINE = re.compile(r"([\\`*_\[\]!|])")
#: Line-leading block markers neutralised so a line can never become a heading,
#: blockquote, list item or thematic break (``>`` is already entity-escaped).
_MD_LINE_LEAD = re.compile(r"^(\s*)([#\-+=])")
_MD_LINE_NUM = re.compile(r"^(\s*)(\d+)([.)])")


def _esc_block(text: Any) -> str:
    """Escape a prose block for the Markdown body (EXP-MD-15).

    Backslash-escapes the inline control characters (``\\ ` * _ [ ] ! |``), entity-
    escapes angle brackets, and neutralises line-leading ``#``/``-``/``+``/``=`` and
    ``N.``/``N)`` so untrusted finding text cannot change the document structure or
    add live links/images. Paragraph breaks (newlines) are preserved; raw text is
    only ever emitted inside a fenced code block."""
    s = str(text if text is not None else "")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = _MD_BLOCK_INLINE.sub(r"\\\1", s)
    lines: list[str] = []
    for line in s.split("\n"):
        lead = _MD_LINE_LEAD.match(line)
        if lead:
            line = f"{lead.group(1)}\\{lead.group(2)}{line[lead.end():]}"
        else:
            num = _MD_LINE_NUM.match(line)
            if num:
                line = f"{num.group(1)}{num.group(2)}\\{num.group(3)}{line[num.end():]}"
        lines.append(line)
    return "\n".join(lines).strip()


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
