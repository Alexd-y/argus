"""F4.1 — bundled report fonts.

Ships nine `@font-face` faces: Inter 300/400/500/600/700/800 + italic and JetBrains
Mono 400/700, each a full-Unicode (Latin + Latin-Ext + Cyrillic) woff2. A missing file
fails CI (the runtime `_font_faces` stays fail-soft so a report never renders with no
CSS, but the shipped set must be complete). Needs `fontTools` (already a backend dep).
"""

from __future__ import annotations

import pytest
from src.reports.renderers.ragnarok_css import (
    _FONT_FILES,
    _FONTS_DIR,
    _font_faces,
    build_css,
)

_EXPECTED = {
    ("Inter", 300, "normal"),
    ("Inter", 400, "normal"),
    ("Inter", 500, "normal"),
    ("Inter", 600, "normal"),
    ("Inter", 700, "normal"),
    ("Inter", 800, "normal"),
    ("Inter", 400, "italic"),
    ("JetBrains Mono", 400, "normal"),
    ("JetBrains Mono", 700, "normal"),
}


def test_nine_faces_declared() -> None:
    assert len(_FONT_FILES) == 9
    assert {(fam, w, st) for fam, w, st, _ in _FONT_FILES} == _EXPECTED
    # Only Inter and JetBrains Mono — no other family leaks into the report.
    assert {fam for fam, _, _, _ in _FONT_FILES} == {"Inter", "JetBrains Mono"}


def test_every_font_file_exists() -> None:
    missing = [fn for *_, fn in _FONT_FILES if not (_FONTS_DIR / fn).is_file()]
    assert not missing, f"missing bundled font file(s): {missing}"


def test_font_faces_embeds_all_nine() -> None:
    css = _font_faces()
    assert css.count("@font-face{") == 9
    assert css.count("base64,") == 9
    assert "font-family:'JetBrains Mono'" in css
    assert "font-weight:800" in css
    assert "font-style:italic" in css


def test_build_css_includes_faces() -> None:
    css = build_css("Ragnarøk by Svalbard Security · Confidential")
    assert "@font-face{" in css
    assert "JetBrains Mono" in css


def test_each_file_is_woff2_with_declared_weight_and_cyrillic() -> None:
    fontTools = pytest.importorskip("fontTools")  # noqa: F841
    from fontTools.ttLib import TTFont

    for _family, weight, style, fname in _FONT_FILES:
        path = _FONTS_DIR / fname
        assert path.is_file(), fname
        f = TTFont(str(path))
        assert f.flavor == "woff2", f"{fname} is not woff2"
        assert f["OS/2"].usWeightClass == weight, f"{fname} usWeightClass"
        italic_bit = bool(f["OS/2"].fsSelection & 0x01)
        assert italic_bit == (style == "italic"), f"{fname} italic flag"
        cmap = f.getBestCmap()
        assert 0x0410 in cmap, f"{fname} missing Cyrillic (U+0410)"  # А
        assert 0x0101 in cmap, f"{fname} missing Latin-Ext (U+0101)"  # ā
