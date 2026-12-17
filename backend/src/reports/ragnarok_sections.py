"""Ragnarøk section registry (§3 / F3).

ONE ordered section list per ``(tier, document)``, shared by the HTML and Markdown
renderers. :func:`build_sections` decides section presence per tier, drops empty
sections, numbers the top-level sections ``1..n`` sequentially (Full Report only; the
Executive Summary and Fix Actions documents use unnumbered H2s), and assigns child
numbers ``N.M``. The renderers own only the per-``kind`` emitters and never write a
section number themselves, so HTML and Markdown can never disagree on numbering or on
which sections exist (REAL-VAL-13 / VAL-MD-24).

The registry is deliberately render-free: it reads only the tier-projected ``doc``
(the single source of truth produced by :func:`build_ragnarok_json`) plus the renderer
``ctx``, and returns a tree of :class:`Section`. Each :class:`Section` carries a
``kind`` discriminator that the format-specific emitter tables key off.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Section kind discriminators. HTML_EMITTERS / MD_EMITTERS in the renderer modules are
# keyed by these; a kind with no emitter for a format is simply not rendered there.
KIND_EXECUTIVE_SUMMARY = "executive_summary"
# F4.15 — zero-finding scans: the "No weaknesses were identified" callout that stands in
# for the owner table / weakness tables / finding details.
KIND_NO_FINDINGS = "no_findings"
KIND_TOP_WEAKNESSES = "top_weaknesses"
KIND_FIX_PLAN_OWNER = "fix_plan_owner"
KIND_FIX_ACTIONS = "fix_actions"
KIND_FINDINGS = "findings"
KIND_ATTACK_SURFACE = "attack_surface"
KIND_WEAKNESS_SUMMARY = "weakness_summary"
KIND_WEAKNESS_DETAILS = "weakness_details"
KIND_COMPLIANCE = "compliance"
KIND_DARK_WEB = "dark_web"
KIND_EXPOSED_IDENTITIES = "exposed_identities"
KIND_ASSETS_APPENDIX = "assets_appendix"
# F3.6 — Full-Surface-only deliverables.
KIND_ROADMAP = "roadmap"
KIND_HARDENING = "hardening"
# F3.9 — upgrade block (Overview → Continuous, Continuous → Full Surface; never on
# Full Surface). Gated by ``doc['upsell']`` presence, which the JSON builder sets.
KIND_UPSELL = "upsell"
# F3.10 — Methodology & Disclaimer appendix (every tier; Full Report + MD mirror).
KIND_METHODOLOGY = "methodology"
# Target Intelligence (§3 / F3.2) — a parent with per-sub-block children.
KIND_TARGET_INTELLIGENCE = "target_intelligence"
KIND_TI_DOMAIN = "ti_domain"
KIND_TI_DNS = "ti_dns"
KIND_TI_EMAIL_AUTH = "ti_email_auth"
KIND_TI_WEB_STACK = "ti_web_stack"
KIND_TI_ASN = "ti_asn"
KIND_TI_PORTS = "ti_ports"
KIND_TI_TLS = "ti_tls"
KIND_TI_HEADERS = "ti_headers"


@dataclass
class Section:
    """One report section. ``number`` is assigned by :func:`build_sections`.

    ``number`` is ``""`` for an unnumbered heading, ``"3"`` for a numbered top-level
    section, and ``"2.1"`` for a child. ``label`` reproduces the exact heading text the
    renderers print (``"3. Compliance Relevance"`` / ``"2.1 Weakness Summary"``).
    """

    kind: str
    title: str
    payload: Any = None
    children: list[Section] = field(default_factory=list)
    number: str = ""

    @property
    def label(self) -> str:
        if not self.number:
            return self.title
        sep = " " if "." in self.number else ". "
        return f"{self.number}{sep}{self.title}"


def _dark_web_present(doc: dict[str, Any]) -> bool:
    """A dark-web section renders only when the mapped block carries content."""
    dw = doc.get("darkWeb")
    return bool(dw and (dw.get("exposures") or dw.get("summary")))


def _target_intel_section(doc: dict[str, Any]) -> Section | None:
    """Build the Target Intelligence section (§3 / F3.2) from ``doc['argus']``.

    WHOIS/DNS/mail-auth/web-stack children are granted to every tier (shown with their
    ``Not collected`` / ``Not assessed`` sentinels when a source did not run); the TLS
    and HTTP-header children are present only when the tier granted them (the JSON
    builder already drops ``tls``/``headers`` below Continuous). Returns ``None`` when
    the document carries no intelligence at all, so the section leaves no empty heading.
    """
    argus = doc.get("argus")
    if not isinstance(argus, dict) or not argus:
        return None
    intel = argus.get("intel")
    children: list[Section] = []
    if isinstance(intel, dict) and intel:
        children.append(Section(KIND_TI_DOMAIN, "Domain registration", payload=intel.get("whois")))
        children.append(Section(KIND_TI_DNS, "DNS", payload=intel.get("dns")))
        children.append(
            Section(KIND_TI_EMAIL_AUTH, "Email authentication", payload=intel.get("email_auth"))
        )
        children.append(Section(KIND_TI_WEB_STACK, "Web stack", payload=intel.get("technologies")))
        # ASN/network + open ports (REAL-MID-15). The public JSON carries ``intel.asn``
        # and ``intel.ports`` with no other Target-Intelligence representation, so both
        # are rendered here to keep JSON↔HTML/MD parity. (The cert-summary ``intel.tls``
        # is stripped from the JSON instead — the TLS section renders ``argus.tls``.)
        children.append(Section(KIND_TI_ASN, "Network (ASN)", payload=intel.get("asn")))
        children.append(Section(KIND_TI_PORTS, "Open ports / services", payload=intel.get("ports")))
    if argus.get("tls"):
        children.append(Section(KIND_TI_TLS, "TLS", payload=argus.get("tls")))
    if argus.get("headers"):
        children.append(
            Section(KIND_TI_HEADERS, "HTTP security headers", payload=argus.get("headers"))
        )
    if not children:
        return None
    return Section(
        KIND_TARGET_INTELLIGENCE, "Target Intelligence", payload=argus, children=children
    )


def _upsell_section(doc: dict[str, Any]) -> Section:
    """F3.9 — the upgrade block as a :class:`Section`; its heading is the block title
    (``Upgrade to Continuous`` / ``Upgrade to Full Surface``)."""
    upsell = doc.get("upsell") or {}
    title = upsell.get("title") or "Upgrade"
    return Section(KIND_UPSELL, title, payload=upsell)


def _assign_numbers(sections: list[Section], *, numbered: bool) -> None:
    """Number top-level sections ``1..n`` and their children ``N.M`` (in place)."""
    if not numbered:
        return
    for i, section in enumerate(sections, 1):
        section.number = str(i)
        for j, child in enumerate(section.children, 1):
            child.number = f"{section.number}.{j}"


def build_sections(
    doc: dict[str, Any],
    tier: str,
    document: str,
    ctx: dict[str, Any] | None = None,  # noqa: ARG001 — reserved for F3.x (upsell/scanId)
) -> list[Section]:
    """Return the ordered, presence-filtered, numbered section tree for a document.

    Full Report numbers its top-level H2s ``1..n``; the Executive Summary and Fix
    Actions documents use unnumbered H2s (the reference layout). Sections whose data is
    absent for the tier are dropped before numbering, so the sequence has no gaps.
    """
    tier = (tier or "midgard").strip().lower()
    document = (document or "full_report").strip().lower()
    findings = doc.get("findings", []) or []

    if document == "executive_summary":
        sections = [Section(KIND_EXECUTIVE_SUMMARY, "Executive Summary", payload=doc)]
        if findings:
            sections.append(Section(KIND_TOP_WEAKNESSES, "Top Weaknesses", payload=findings))
        else:
            # F4.15 — no weaknesses: a single callout stands in for Top Weaknesses and
            # the owner table (which would otherwise render as an empty heading).
            sections.append(Section(KIND_NO_FINDINGS, "Assessment Result", payload=doc))
        if _dark_web_present(doc):
            # §1.3 — the Executive Summary carries the condensed Exposed Identities
            # (top identities + plaintext/hashed split + sentence); the full Dark-Web
            # Exposures table lives in the Full Report.
            sections.append(
                Section(KIND_EXPOSED_IDENTITIES, "Exposed Identities", payload=doc.get("darkWeb"))
            )
        if findings:
            sections.append(Section(KIND_FIX_PLAN_OWNER, "Fix Plan by Owner", payload=doc))
        if findings and doc.get("roadmap"):
            # §F3.6 — the Executive Summary carries a condensed roadmap after the owner
            # plan (Full Surface only; the builder returns None below it).
            sections.append(
                Section(KIND_ROADMAP, "Remediation Roadmap", payload=doc.get("roadmap"))
            )
        if doc.get("upsell"):
            # §F3.9 — the upgrade block closes the Executive Summary (not on Full Surface).
            sections.append(_upsell_section(doc))
        numbered = False
    elif document == "fix_actions":
        # F4.15 — a zero-finding Fix Actions is one callout page plus the assessment
        # basis: no owner table, no (empty) Fix Actions list, no roadmap.
        if not findings:
            sections = [Section(KIND_NO_FINDINGS, "Assessment Result", payload=doc)]
            if doc.get("upsell"):
                sections.append(_upsell_section(doc))
            _assign_numbers(sections, numbered=False)
            return sections
        sections = [
            Section(KIND_FIX_PLAN_OWNER, "Fix Plan by Owner", payload=doc),
        ]
        if doc.get("roadmap"):
            sections.append(
                Section(KIND_ROADMAP, "Remediation Roadmap", payload=doc.get("roadmap"))
            )
        sections.append(Section(KIND_FIX_ACTIONS, "Fix Actions", payload=findings))
        if doc.get("upsell"):
            # §F3.9 — the upgrade block follows the locked/short list in Fix Actions.
            sections.append(_upsell_section(doc))
        numbered = False
    else:  # full_report (and the Markdown mirror)
        # F3.3 — Attack Surface is child 2.1 (all tiers), pushing the weakness
        # summary/details to 2.2/2.3. F4.15 — with no findings the Findings section
        # keeps its heading and number but carries only the no-weakness callout; the
        # Weakness Summary and Weakness Details children are omitted.
        findings_children = [
            Section(KIND_ATTACK_SURFACE, "Attack Surface", payload=doc.get("attackSurface")),
        ]
        if findings:
            findings_children.append(
                Section(KIND_WEAKNESS_SUMMARY, "Weakness Summary", payload=findings)
            )
            findings_children.append(
                Section(KIND_WEAKNESS_DETAILS, "Weakness Details", payload=findings)
            )
        sections = [
            Section(KIND_EXECUTIVE_SUMMARY, "Executive Summary", payload=doc),
            Section(KIND_FINDINGS, "Findings", payload=findings, children=findings_children),
        ]
        target_intel = _target_intel_section(doc)
        if target_intel:
            sections.append(target_intel)
        if doc.get("hardening"):
            # §F3.6 — Server configuration review sits between Target Intelligence and
            # Compliance (Full Surface only; the builder returns None below it).
            sections.append(
                Section(KIND_HARDENING, "Server Configuration Review", payload=doc.get("hardening"))
            )
        if doc.get("compliance"):
            sections.append(
                Section(KIND_COMPLIANCE, "Compliance Relevance", payload=doc.get("compliance"))
            )
        if _dark_web_present(doc):
            sections.append(
                Section(KIND_DARK_WEB, "Dark-Web Exposures", payload=doc.get("darkWeb"))
            )
        if doc.get("subdomains"):
            sections.append(
                Section(
                    KIND_ASSETS_APPENDIX,
                    "Appendix — Assets & Subdomains",
                    payload=doc.get("subdomains"),
                )
            )
        if doc.get("upsell"):
            # §F3.9 — the upgrade block sits before the Methodology appendix.
            sections.append(_upsell_section(doc))
        if doc.get("methodology"):
            # §F3.10 — Methodology & Disclaimer is the final Full Report appendix
            # (every tier); the MD mirror renders it too.
            sections.append(
                Section(
                    KIND_METHODOLOGY, "Methodology & Disclaimer", payload=doc.get("methodology")
                )
            )
        numbered = True

    _assign_numbers(sections, numbered=numbered)
    return sections


__all__ = [
    "Section",
    "build_sections",
    "KIND_EXECUTIVE_SUMMARY",
    "KIND_NO_FINDINGS",
    "KIND_TOP_WEAKNESSES",
    "KIND_FIX_PLAN_OWNER",
    "KIND_FIX_ACTIONS",
    "KIND_FINDINGS",
    "KIND_ATTACK_SURFACE",
    "KIND_WEAKNESS_SUMMARY",
    "KIND_WEAKNESS_DETAILS",
    "KIND_COMPLIANCE",
    "KIND_DARK_WEB",
    "KIND_EXPOSED_IDENTITIES",
    "KIND_ASSETS_APPENDIX",
    "KIND_ROADMAP",
    "KIND_HARDENING",
    "KIND_UPSELL",
    "KIND_METHODOLOGY",
    "KIND_TARGET_INTELLIGENCE",
    "KIND_TI_DOMAIN",
    "KIND_TI_DNS",
    "KIND_TI_EMAIL_AUTH",
    "KIND_TI_WEB_STACK",
    "KIND_TI_TLS",
    "KIND_TI_HEADERS",
]
