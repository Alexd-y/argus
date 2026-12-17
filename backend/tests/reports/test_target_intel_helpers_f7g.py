"""F7-G — Target Intelligence honesty / readability helpers (REAL-MID-14, VAL-21).

Unit coverage for the pure data-shaping helpers added in the F7-G residual pass:

* ``midgard_free.fmt_report_date`` — raw ISO timestamps become human calendar dates in
  customer bytes, while sentinels and non-date values pass through unchanged.
* ``midgard_free._filter_meta_tech`` — WhatWeb/httpx meta-plugins (page metadata,
  response-header markers) are dropped from the Web-stack list; real tech survives.
* ``asgard_paid._normalize_issuer`` — a testssl issuer string is reordered to lead with
  the recognizable CA; a plain value is returned untouched (never invented).
* ``asgard_paid.build_tls_analysis`` — an empty protocol list renders the not-assessed
  sentinel in the summary, never the ``see scan`` literal (REAL-VAL-21c).
"""

from __future__ import annotations

from src.reports.asgard_paid import NOT_ASSESSED, _normalize_issuer, build_tls_analysis
from src.reports.generators import ReportData, ReportSummary
from src.reports.midgard_free import _filter_meta_tech, fmt_report_date


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=0, high=0, medium=0, low=0, info=0),
        findings=[],
        technologies=[],
        created_at="2026-12-07T08:05:58.729428+00:00",
    )


# --- fmt_report_date ----------------------------------------------------------------


def test_fmt_report_date_iso_timestamp_to_human() -> None:
    assert fmt_report_date("2026-12-07T08:05:58.729428+00:00") == "7 December 2026"


def test_fmt_report_date_date_only() -> None:
    assert fmt_report_date("2023-07-19") == "19 July 2023"
    assert fmt_report_date("2027-01-02") == "2 January 2027"


def test_fmt_report_date_sentinel_and_empty_pass_through() -> None:
    # A non-date value (a sentinel) is returned unchanged so ``or SENTINEL`` keeps working.
    assert fmt_report_date("Not collected") == "Not collected"
    assert fmt_report_date("") == ""
    assert fmt_report_date(None) == ""


def test_fmt_report_date_is_deterministic() -> None:
    # No wall-clock: the same input always maps to the same output.
    assert fmt_report_date("2026-12-07") == fmt_report_date("2026-12-07T23:59:59Z")


# --- _filter_meta_tech --------------------------------------------------------------


def test_filter_meta_tech_drops_noise_keeps_real() -> None:
    raw = [
        "nginx",
        "HTML5",
        "HTTPServer",  # not in denylist verbatim but 'ip'/'country' etc are
        "WordPress 6.4",
        "Country",
        "Title",
        "UncommonHeaders",
        "Cookies",
        "HTTP/1.1",
        "X-Frame-Options",
    ]
    out = _filter_meta_tech(raw)
    assert "nginx" in out
    assert "WordPress 6.4" in out
    # Meta-plugins / markup markers / response headers are gone.
    for noise in ("HTML5", "Country", "Title", "UncommonHeaders", "Cookies", "HTTP/1.1"):
        assert noise not in out
    assert "X-Frame-Options" not in out


def test_filter_meta_tech_is_case_insensitive_and_dedups() -> None:
    out = _filter_meta_tech(["NGINX", "nginx", "Html5", "nginx"])
    assert out == ["NGINX"]  # first-seen token kept, later dups + noise dropped


def test_filter_meta_tech_empty() -> None:
    assert _filter_meta_tech([]) == []


# --- _normalize_issuer --------------------------------------------------------------


def test_normalize_issuer_reorders_testssl_shape() -> None:
    assert _normalize_issuer("YR1 (Let's Encrypt from US)") == "Let's Encrypt (YR1)"
    assert _normalize_issuer("R3 (Let's Encrypt from US)") == "Let's Encrypt (R3)"


def test_normalize_issuer_without_country_suffix() -> None:
    assert _normalize_issuer("R3 (Let's Encrypt)") == "Let's Encrypt (R3)"


def test_normalize_issuer_plain_value_untouched() -> None:
    # Already a plain CA name (no parenthesised shape) — returned verbatim, not invented.
    assert _normalize_issuer("DigiCert Global G2") == "DigiCert Global G2"
    assert _normalize_issuer("") == ""


# --- build_tls_analysis summary: no 'see scan' literal ------------------------------


def _ctx_with_tls(protocols: list[str]) -> dict:
    return {
        "valhalla_context": {
            "ssl_tls_analysis": {
                "issuer": "YR1 (Let's Encrypt from US)",
                "subject": "x.test",
                "san": ["x.test"],
                "valid_from": "2026-01-01",
                "valid_to": "2027-01-01",
                "protocols": protocols,
                "hsts": "max-age=31536000",
            }
        }
    }


def test_tls_summary_no_protocols_uses_not_assessed_not_see_scan() -> None:
    out = build_tls_analysis(_data(), _ctx_with_tls([]))
    summary = out["summary"]
    assert "see scan" not in summary
    assert NOT_ASSESSED in summary


def test_tls_summary_lists_protocols_when_present() -> None:
    out = build_tls_analysis(_data(), _ctx_with_tls(["TLSv1.2", "TLSv1.3"]))
    assert "TLSv1.2" in out["summary"]
    assert "see scan" not in out["summary"]


def test_tls_summary_issuer_is_normalized() -> None:
    out = build_tls_analysis(_data(), _ctx_with_tls(["TLSv1.3"]))
    # The reordered CA name reaches the rendered summary / issuer row.
    assert "Let's Encrypt (YR1)" in out["summary"]
    issuer_row = next(r for r in out["rows"] if r["check"] == "Certificate Issuer")
    assert issuer_row["result"] == "Let's Encrypt (YR1)"
