"""F4.12 — severity colours.

Fills for charts/backgrounds: critical #dc2626, high #ea580c, medium #d97706,
low #2563eb, info #64748b. Pills carry a darker text tone so the text clears WCAG AA
(>=4.5:1) on its pastel background: #b91c1c, #c2410c, #b45309, #1d4ed8, #475569. This
test computes the contrast straight from the CSS tokens.
"""

from __future__ import annotations

import re

from src.reports.renderers.ragnarok_css import build_css

_CSS = build_css("x")

_EXPECTED_FILL = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#64748b",
}


def _token(name: str) -> str:
    m = re.search(rf"--{re.escape(name)}:\s*(#[0-9a-fA-F]{{6}})", _CSS)
    assert m, f"token --{name} not found in CSS"
    return m.group(1).lower()


def _lin(c: int) -> float:
    x = c / 255
    return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4


def _luminance(hexs: str) -> float:
    r, g, b = int(hexs[1:3], 16), int(hexs[3:5], 16), int(hexs[5:7], 16)
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast(fg: str, bg: str) -> float:
    a, b = _luminance(fg), _luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


def test_fill_tokens_match_spec() -> None:
    for sev, expected in _EXPECTED_FILL.items():
        assert _token(f"sev-{sev}") == expected, sev


def test_pill_text_clears_wcag_aa_on_pastel() -> None:
    for sev in _EXPECTED_FILL:
        text = _token(f"sev-{sev}-tx")
        bg = _token(f"sev-{sev}-bg")
        ratio = _contrast(text, bg)
        assert ratio >= 4.5, f"{sev}: text {text} on {bg} = {ratio:.2f}:1 (< 4.5)"


def test_pills_use_text_tokens_not_fills() -> None:
    # Each severity pill must take its color from the -tx text token (the fill token as
    # text on its own pastel fails AA).
    for sev in _EXPECTED_FILL:
        cls = "info,.pill.informational" if sev == "info" else sev
        m = re.search(rf"\.pill\.{cls}\{{[^}}]*color:var\(--sev-{sev}-tx\)", _CSS)
        assert m, f".pill.{sev} does not use --sev-{sev}-tx"
