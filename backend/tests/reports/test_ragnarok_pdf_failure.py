"""F6.2 / EXP-PDF-06 / REAL-PIPE-05 / FA-15 — a PDF that cannot be produced is an
error, never a silent omission or an HTML document mislabelled as a PDF.

* ``_html_to_pdf_bytes`` raises ``PdfBackendUnavailable`` (a RuntimeError subtype)
  when no engine is available or every backend fails.
* ``ChromiumBackend.is_available()`` verifies the browser binary exists, not only
  that the package imports.
* ``render_ragnarok_bundle_objects`` omits the missing PDF (the F6 gate fails the
  report) but still renders the HTML twin.
"""

from __future__ import annotations

import pytest

from src.reports import pdf_backend as pb
from src.reports.renderers import ragnarok_html as rh


def test_pdf_backend_unavailable_is_runtimeerror() -> None:
    assert issubclass(pb.PdfBackendUnavailable, RuntimeError)


def test_html_to_pdf_raises_when_no_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pb.ChromiumBackend, "is_available", staticmethod(lambda: False))
    monkeypatch.setattr(pb.WeasyPrintBackend, "is_available", staticmethod(lambda: False))
    with pytest.raises(pb.PdfBackendUnavailable):
        rh._html_to_pdf_bytes(
            "<html><body>x</body></html>",
            document="full_report",
            tier="midgard",
            completed="2026-01-01",
        )


def test_chromium_is_available_false_without_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """Package importable but the Chromium executable is absent → unavailable."""
    pb.ChromiumBackend._browser_present = None  # reset the per-process cache
    monkeypatch.setattr(
        pb.ChromiumBackend, "_chromium_binary_exists", staticmethod(lambda _pw: False)
    )
    # Force the import branch to succeed so only the binary check decides.
    import sys
    import types

    fake = types.ModuleType("playwright.sync_api")
    fake.sync_playwright = lambda: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake)
    try:
        assert pb.ChromiumBackend.is_available() is False
    finally:
        pb.ChromiumBackend._browser_present = None


def test_bundle_omits_missing_pdf_but_keeps_html(monkeypatch: pytest.MonkeyPatch) -> None:
    """A PDF-render failure drops the PDF (gate catches it) yet the HTML survives."""
    from src.reports import ragnarok_bundle as rb

    monkeypatch.setattr(rb, "render_document_html", lambda *a, **k: "<html>doc</html>")

    def _boom(*_a: object, **_k: object) -> bytes:
        raise pb.PdfBackendUnavailable("no engine")

    monkeypatch.setattr(rb, "render_document_pdf", _boom)
    monkeypatch.setattr(rb, "render_ragnarok_json_str", lambda *a, **k: "{}")
    monkeypatch.setattr(rb, "render_markdown", lambda *a, **k: "# md")
    monkeypatch.setattr(rb, "render_findings_csv", lambda *a, **k: "id\n")

    objects = rb.render_ragnarok_bundle_objects(
        object(),
        tier="midgard",
        context={"clientName": "C", "domain": "d", "completedAt": "2026-01-01"},
    )
    fmts = sorted((o.document, o.format) for o in objects)
    # three HTML docs + json/md/csv, but zero PDFs.
    assert not any(o.format == "pdf" for o in objects)
    assert sum(1 for o in objects if o.format == "html") == 3
    assert {("full_report", "json"), ("full_report", "md"), ("full_report", "csv")} <= set(fmts)
