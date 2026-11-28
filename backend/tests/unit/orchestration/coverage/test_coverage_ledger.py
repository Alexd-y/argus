"""S3 — coverage ledger unit tests (offline)."""

from __future__ import annotations

from src.orchestration.coverage import CheckStatus, CoverageLedger, CoverageUnitKind


def test_declare_sets_unchecked():
    led = CoverageLedger()
    led.declare("endpoint", "https://x/q", "sqli")
    assert led.status_of("endpoint", "https://x/q", "sqli") is CheckStatus.UNCHECKED


def test_declare_is_idempotent_and_does_not_clobber():
    led = CoverageLedger()
    led.declare("endpoint", "e1", "xss")
    led.mark_checked("endpoint", "e1", "xss")
    led.declare("endpoint", "e1", "xss")  # must NOT reset to unchecked
    assert led.status_of("endpoint", "e1", "xss") is CheckStatus.CHECKED


def test_mark_checked_and_gap():
    led = CoverageLedger()
    led.mark_checked("asset", "host-1", "misconfig")
    led.mark_gap("input_surface", "param:id", "idor")
    assert led.status_of("asset", "host-1", "misconfig") is CheckStatus.CHECKED
    assert led.status_of("input_surface", "param:id", "idor") is CheckStatus.GAP


def test_finalize_gaps_promotes_unchecked():
    led = CoverageLedger()
    led.declare("endpoint", "e1", "xss")
    led.mark_checked("endpoint", "e2", "xss")
    led.finalize_gaps()
    assert led.status_of("endpoint", "e1", "xss") is CheckStatus.GAP
    assert led.status_of("endpoint", "e2", "xss") is CheckStatus.CHECKED


def test_gaps_lists_only_gaps_sorted():
    led = CoverageLedger()
    led.mark_gap("endpoint", "b", "xss")
    led.mark_gap("endpoint", "a", "sqli")
    led.mark_checked("endpoint", "c", "ssrf")
    gaps = led.gaps()
    assert len(gaps) == 2
    assert [g["unit_ref"] for g in gaps] == ["a", "b"]  # sorted


def test_summary_and_ratio():
    led = CoverageLedger()
    led.mark_checked("endpoint", "e1", "xss")
    led.mark_checked("endpoint", "e2", "xss")
    led.mark_gap("endpoint", "e3", "xss")
    led.declare("endpoint", "e4", "xss")
    s = led.summary()
    assert s["checked"] == 2 and s["gap"] == 1 and s["unchecked"] == 1 and s["total"] == 4
    assert led.coverage_ratio() == 0.5


def test_unit_kind_normalized():
    led = CoverageLedger()
    led.mark_checked("ENDPOINT", "e1", "XSS")
    # Case-insensitive kind + check_class.
    assert led.status_of("endpoint", "e1", "xss") is CheckStatus.CHECKED


def test_invalid_unit_kind_raises():
    led = CoverageLedger()
    try:
        led.declare("not_a_kind", "x", "xss")
        raised = False
    except ValueError:
        raised = True
    assert raised
    assert set(CoverageUnitKind) == {
        CoverageUnitKind.ASSET,
        CoverageUnitKind.ENDPOINT,
        CoverageUnitKind.TRUST_BOUNDARY,
        CoverageUnitKind.INPUT_SURFACE,
    }
