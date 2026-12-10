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
KIND_TOP_WEAKNESSES = "top_weaknesses"
KIND_FIX_PLAN_OWNER = "fix_plan_owner"
KIND_FIX_ACTIONS = "fix_actions"
KIND_FINDINGS = "findings"
KIND_WEAKNESS_SUMMARY = "weakness_summary"
KIND_WEAKNESS_DETAILS = "weakness_details"
KIND_COMPLIANCE = "compliance"
KIND_DARK_WEB = "dark_web"
KIND_ASSETS_APPENDIX = "assets_appendix"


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
    ctx: (
        dict[str, Any] | None
    ) = None,  # noqa: ARG001 — reserved for F3.1+ payloads (argus/scanId/upsell)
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
        sections = [
            Section(KIND_EXECUTIVE_SUMMARY, "Executive Summary", payload=doc),
            Section(KIND_TOP_WEAKNESSES, "Top Weaknesses", payload=findings),
        ]
        if _dark_web_present(doc):
            sections.append(
                Section(KIND_DARK_WEB, "Dark-Web Exposures", payload=doc.get("darkWeb"))
            )
        sections.append(Section(KIND_FIX_PLAN_OWNER, "Fix Plan by Owner", payload=doc))
        numbered = False
    elif document == "fix_actions":
        sections = [
            Section(KIND_FIX_PLAN_OWNER, "Fix Plan by Owner", payload=doc),
            Section(KIND_FIX_ACTIONS, "Fix Actions", payload=findings),
        ]
        numbered = False
    else:  # full_report (and the Markdown mirror)
        sections = [
            Section(KIND_EXECUTIVE_SUMMARY, "Executive Summary", payload=doc),
            Section(
                KIND_FINDINGS,
                "Findings",
                payload=findings,
                children=[
                    Section(KIND_WEAKNESS_SUMMARY, "Weakness Summary", payload=findings),
                    Section(KIND_WEAKNESS_DETAILS, "Weakness Details", payload=findings),
                ],
            ),
        ]
        if doc.get("frameworks"):
            sections.append(
                Section(KIND_COMPLIANCE, "Compliance Relevance", payload=doc.get("frameworks"))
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
        numbered = True

    _assign_numbers(sections, numbered=numbered)
    return sections


__all__ = [
    "Section",
    "build_sections",
    "KIND_EXECUTIVE_SUMMARY",
    "KIND_TOP_WEAKNESSES",
    "KIND_FIX_PLAN_OWNER",
    "KIND_FIX_ACTIONS",
    "KIND_FINDINGS",
    "KIND_WEAKNESS_SUMMARY",
    "KIND_WEAKNESS_DETAILS",
    "KIND_COMPLIANCE",
    "KIND_DARK_WEB",
    "KIND_ASSETS_APPENDIX",
]
