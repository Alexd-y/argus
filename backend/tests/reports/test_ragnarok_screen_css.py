"""F4.13 — HTML on screen.

@media screen turns the document into a stack of 210 mm centred sheets with shadows
(cover included) and, at >= 1100 px, lifts the TOC into a sticky sidebar. The print CSS
is untouched: the finding page-break rule and the @page footer stay in @media print.
"""

from __future__ import annotations

from src.reports.renderers.ragnarok_css import build_css


def _css() -> str:
    return build_css("ACME · Confidential")


def test_screen_media_block_makes_the_cover_a_centred_sheet() -> None:
    css = _css()
    assert "@media screen" in css
    # The cover becomes a 210 mm sheet (not the full-bleed print cover).
    assert ".cover{width:210mm" in css


def test_sticky_toc_sidebar_at_wide_viewport() -> None:
    css = _css()
    assert "@media screen and (min-width:1100px)" in css
    assert ".toc-wrap{position:fixed" in css


def test_screen_hides_the_print_only_leaders_and_page_numbers() -> None:
    css = _css()
    assert ".toc .ldr,.toc .pg{display:none;}" in css


def test_print_css_is_unchanged() -> None:
    css = _css()
    # The print block and its page-break rule still exist.
    assert "@media print" in css
    assert ".finding.compact.sev-critical,.finding.compact.sev-high{break-before:page;}" in css
    # The @page footer counter is still present (not moved into @media screen).
    assert "@page{size:A4 portrait" in css
