"""F7-F / REAL-MID-06, REAL-ASG-11/12, REAL-VAL-23 — the release gate rejects
internal QA / telemetry phrasing in customer bytes, without false-positiving on a
legitimate finding that merely mentions a status code like 429.
"""

from __future__ import annotations

import src.reports.ragnarok_release_gate as gate


def _leaks(text: str) -> list[str]:
    return gate._scan_forbidden("report.html", text, tenant_id=None)


def test_telemetry_phrases_are_flagged():
    for phrase in (
        "WSTG coverage: 22%",
        "Tool health: degraded",
        "Evidence confidence: moderate",
        "Evidence quality is weak unless the full flow is validated",
        "Narrative aligned to verified metrics above.",
        "security_headers_analysis: parsed_from_fallback",
        "raw_meta_exit_code:2; stderr:...",
    ):
        hits = _leaks(phrase)
        assert any("internal telemetry phrase" in h for h in hits), phrase


def test_legit_rate_limit_text_is_not_flagged():
    # A real Full-Surface finding may describe a 429 result — this must not trip.
    text = "5 sequential POST login attempts returned [200, 401] with no 429 Too Many Requests"
    hits = _leaks(text)
    assert not any("telemetry" in h for h in hits), hits
