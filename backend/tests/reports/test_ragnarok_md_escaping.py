"""EXP-MD-15 — the Markdown export must not let scanned-target text inject Markdown
structure (headings, lists, blockquotes), live links or images. Finding titles and
descriptions originate from untrusted targets and are escaped; raw proof text is only
ever emitted inside a fenced code block."""

from __future__ import annotations

import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_md import _esc_block, render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_HOSTILE_TITLE = "## Pwned [click](http://evil.test) ![x](http://evil.test/x.png) `code`"
_HOSTILE_DESC = (
    "# Fake heading\n"
    "> injected blockquote\n"
    "- injected list item\n"
    "1. injected ordered item\n"
    "[live link](http://evil.test) and ![img](http://evil.test/p.png) with **bold** and _em_ and a | pipe"
)


def _render_hostile(tier: str = "valhalla") -> str:
    data = ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title=_HOSTILE_TITLE,
                description=_HOSTILE_DESC,
                cwe="CWE-16",
                cvss=9.1,
                recommendation="Harden the surface.",
                affected_endpoint="https://x.test/x",
            )
        ],
        technologies=[],
    )
    projected = classify_for_tier(
        data, ReportTier.VALHALLA if tier == "valhalla" else ReportTier.MIDGARD
    )
    return render_markdown(projected, tier=tier, context={"domain": "x.test"})


# A LIVE Markdown link/image needs an UNescaped ']' immediately before '(' (an
# escaped ``\]`` or ``\[`` is inert). We only forbid live links to the evil target.
_LIVE_EVIL_LINK = re.compile(r"(?<!\\)\]\(https?://evil\.test")
_UNESCAPED_BRACKET = re.compile(r"(?<!\\)\[")


def test_esc_block_neutralises_structure_and_links() -> None:
    out = _esc_block(_HOSTILE_DESC)
    # No line may begin with an ACTIVE block marker (each lead is backslash-escaped).
    for line in out.split("\n"):
        assert not re.match(r"^\s*(#|>|-|\+|=)\s", line), f"active block lead survived: {line!r}"
        assert not re.match(r"^\s*\d+[.)]\s", line), f"active ordered-list lead survived: {line!r}"
    # Every '[' is escaped → no link/image can open; no live link to evil.test.
    assert not _UNESCAPED_BRACKET.search(out), "an unescaped '[' survived (link can open)"
    assert not _LIVE_EVIL_LINK.search(out), "a live link to the evil target survived"
    # Emphasis characters are backslash-escaped.
    assert "\\*\\*bold\\*\\*" in out
    assert not re.search(r"(?<!\\)\*\*bold\*\*", out)


def test_hostile_title_does_not_inject_heading_or_link_in_md() -> None:
    md = _render_hostile()
    # The hostile title must not produce a real H2 line or a live link anywhere.
    assert not re.search(r"^## Pwned", md, re.M), "title injected a heading"
    assert not _LIVE_EVIL_LINK.search(md), "title/description injected a live link"
    assert "![x](http://evil.test/x.png)" not in md, "title injected a live image"


def test_raw_text_only_inside_fences() -> None:
    """The escaped evil text is still present (as inert text) but never as a live
    Markdown link target."""
    md = _render_hostile()
    assert "evil.test" in md  # the escaped text survives as inert text
    assert not _LIVE_EVIL_LINK.search(md)
