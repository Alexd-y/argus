"""S3 — pre-flight schema validation wrapper tests (offline, fail-soft)."""

from __future__ import annotations

import subprocess

from src.reports.schema import preflight


def test_skipped_when_node_absent(monkeypatch):
    monkeypatch.setattr(preflight, "_node_bin", lambda: None)
    res = preflight.validate_findings([{"id": "F-1"}])
    assert res.ok is True and res.skipped is True
    assert bool(res) is True


def test_real_schema_fail_is_reported(monkeypatch):
    monkeypatch.setattr(preflight, "_node_bin", lambda: "node")

    class _CP:
        returncode = 1
        stdout = ""
        stderr = "ERROR: id must be a string\nFAIL: 1 validation error(s)"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _CP())
    res = preflight.validate_findings([{"bad": True}])
    assert res.ok is False
    assert any("validation error" in e or "id must be" in e for e in res.errors)


def test_harness_error_is_skipped_not_failed(monkeypatch):
    # The vendored validator hardens reads with Unix-only flags and fails to run
    # on some platforms; that must be fail-soft (skipped), not a schema FAIL.
    monkeypatch.setattr(preflight, "_node_bin", lambda: "node")

    class _CP:
        returncode = 1
        stdout = ""
        stderr = "Failed to read findings JSON: OS no-follow protection unavailable"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _CP())
    res = preflight.validate_findings([{"id": "F-1"}])
    assert res.ok is True and res.skipped is True


def test_pass_is_ok(monkeypatch):
    monkeypatch.setattr(preflight, "_node_bin", lambda: "node")

    class _CP:
        returncode = 0
        stdout = "PASS: 1 findings valid"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _CP())
    res = preflight.validate_findings([{"id": "F-1"}])
    assert res.ok is True and res.skipped is False


def test_real_run_does_not_raise():
    # On this host the vendored validator may or may not run; either way the
    # wrapper must return a PreflightResult without raising.
    res = preflight.validate_findings([{"id": "F-1", "title": "x", "severity": "low"}])
    assert isinstance(res, preflight.PreflightResult)
