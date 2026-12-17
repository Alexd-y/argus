"""F7-E1 / REAL-ASG-09 — HTTP security-header posture is honest.

The header table must reflect the real document response, with a tri-state
status (present / missing / not assessed) and the observed value, and must never
show "keep" advice beside a header reported missing, nor flatten uncollected
data to "Missing". ``_hsts_status(None)`` is "not assessed", never a false
"Absent / fail".
"""

from __future__ import annotations

from types import SimpleNamespace

import src.reports.asgard_paid as ap
from src.reports.renderers.ragnarok_html import _ti_headers_body
from src.reports.renderers.ragnarok_md import _md_ti_headers_body


def _report(findings=None):
    return SimpleNamespace(findings=list(findings or []))


# --------------------------------------------------------------------------- #
# _hsts_status — None (uncollected) is "not assessed", not a false fail
# --------------------------------------------------------------------------- #


def test_hsts_status_none_is_not_assessed():
    display, status = ap._hsts_status(None)
    assert status == ap.NOT_ASSESSED
    assert display == ap.NOT_ASSESSED
    # Never the false-fail the old code produced for uncollected data.
    assert status != "fail"
    assert display != "Absent"


def test_hsts_status_not_offered_is_a_real_absent_observation():
    # A collected "not offered" (testssl) is a true observation → Absent / fail.
    _display, status = ap._hsts_status("not offered")
    assert status == "fail"


def test_hsts_status_positive_max_age_passes():
    display, status = ap._hsts_status("max-age=31536000; includeSubDomains")
    assert status == "pass"
    assert "max-age=31536000" in display


# --------------------------------------------------------------------------- #
# build_header_analysis — tri-state + observed value + conditional advice
# --------------------------------------------------------------------------- #


def test_header_analysis_uncollected_is_not_assessed_not_missing():
    out = ap.build_header_analysis(_report(), None)
    assert out["rows"], "always emits the reviewed-header rows"
    for r in out["rows"]:
        assert r["status"] == "not_assessed"
        assert r["present"] is False
        # No "keep" advice and no "Missing" verdict when nothing was collected.
        assert "keep" not in r["recommended"].lower()
    # The uncollected summary is explicit, never a false "0 of N present".
    assert "not" in out["summary"].lower()


def test_header_analysis_missing_header_never_says_keep():
    # Observed rows present → the ones NOT in the observed set are genuinely missing.
    ctx = {
        "valhalla_context": {
            "security_headers_table_rows": [
                {
                    "header": "Strict-Transport-Security",
                    "status": "present",
                    "observed": "max-age=63072000",
                },
            ]
        }
    }
    out = ap.build_header_analysis(_report(), ctx)
    by_name = {r["header"]: r for r in out["rows"]}
    # X-Content-Type-Options was not observed → missing, and its advice must be a
    # "set it" instruction, never "nosniff — keep".
    xcto = by_name["X-Content-Type-Options"]
    assert xcto["status"] == "missing"
    assert xcto["present"] is False
    assert "keep" not in xcto["recommended"].lower()
    assert "nosniff" in xcto["recommended"].lower()
    # The present header carries its observed value and a maintain/keep-style note.
    hsts = by_name["Strict-Transport-Security"]
    assert hsts["status"] == "present"
    assert hsts["present"] is True
    assert "63072000" in (hsts.get("observed") or "")


def test_header_analysis_present_from_finding_response_headers():
    # Observed values can come from a finding's parsed response headers.
    f = SimpleNamespace(
        response_headers={"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff"}
    )
    out = ap.build_header_analysis(_report([f]), None)
    by_name = {r["header"]: r for r in out["rows"]}
    assert by_name["X-Frame-Options"]["status"] == "present"
    assert by_name["X-Frame-Options"]["observed"] == "SAMEORIGIN"
    assert by_name["Content-Security-Policy"]["status"] == "missing"


# --------------------------------------------------------------------------- #
# Renderers — tri-state word + observed value, no "keep" on missing
# --------------------------------------------------------------------------- #


def test_ti_headers_html_renders_tristate_and_observed():
    hdr = {
        "summary": "s",
        "rows": [
            {
                "header": "Strict-Transport-Security",
                "present": True,
                "status": "present",
                "observed": "max-age=63072000",
                "recommended": "Present — maintain across releases.",
            },
            {
                "header": "X-Content-Type-Options",
                "present": False,
                "status": "missing",
                "observed": "—",
                "recommended": "Set X-Content-Type-Options: nosniff.",
            },
            {
                "header": "Permissions-Policy",
                "present": False,
                "status": "not_assessed",
                "observed": "—",
                "recommended": "Not assessed — header was not captured.",
            },
        ],
    }
    html = _ti_headers_body(hdr)
    assert "Present" in html
    assert "max-age=63072000" in html  # observed value shown
    assert "Missing" in html
    assert "Not assessed" in html
    # Never "keep" next to the missing header.
    assert "keep" not in html.lower()


def test_ti_headers_md_renders_tristate():
    hdr = {
        "rows": [
            {
                "header": "X-Frame-Options",
                "present": False,
                "status": "not_assessed",
                "observed": "—",
                "recommended": "Not assessed.",
            },
        ],
    }
    lines = _md_ti_headers_body(hdr)
    joined = "\n".join(lines)
    assert "Not assessed" in joined
    assert "Missing" not in joined  # not_assessed is not flattened to Missing
