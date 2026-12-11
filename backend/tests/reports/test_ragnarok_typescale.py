"""F4.2 — type scale and frame.

A single token scale drives every font-size; the body uses it with line-height 1.48
and the dark-slate body colour; the page frame is A4 with 18/17/20 mm margins.
"""

from __future__ import annotations

import re

from src.reports.renderers.ragnarok_css import build_css

_CSS = build_css("x")

_TOKENS = {
    "--fs-body": "9.2pt",
    "--fs-h2": "15pt",
    "--fs-h3": "12.5pt",
    "--fs-table": "8.2pt",
    "--fs-th": "7.4pt",
    "--fs-pill": "7pt",
    "--fs-callout": "8pt",
    "--fs-footer": "7.5pt",
    "--fs-small": "7pt",
    "--ink-body": "#334155",
}


def test_type_scale_tokens_defined() -> None:
    for name, value in _TOKENS.items():
        assert re.search(rf"{re.escape(name)}:\s*{re.escape(value)}", _CSS), name


def test_body_uses_tokens_and_slate_copy() -> None:
    m = re.search(r"(?m)^body\{([^}]*)\}", _CSS)
    assert m, "body rule missing"
    decl = m.group(1)
    assert "font-size:var(--fs-body)" in decl
    assert "line-height:1.48" in decl
    assert "color:var(--ink-body)" in decl


def test_page_frame_is_a4_with_asymmetric_margins() -> None:
    m = re.search(r"@page\{([^@]*?)(?:@|\})", _CSS)
    assert m, "@page rule missing"
    assert "size:A4 portrait" in m.group(1)
    assert "margin:18mm 17mm 20mm" in m.group(1)


def test_section_opening_heading_has_no_top_margin() -> None:
    assert re.search(r"\.section[^{]*>h2[^{]*\{[^}]*margin-top:0", _CSS)
