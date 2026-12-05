"""Ragnarøk visual design parity + structural fidelity (PROMPT §6.2, §7).

Two layers:

1. **Structural fidelity (runs everywhere).** The reference dataset
   (``sample_report.json``) loaded through the adapter must flow through
   ``classify_for_tier`` and every renderer, reproducing the sample's finding
   volume and sections, and the Valhalla JSON must re-validate against
   ``ragnarok-2.1.0.schema.json``. This needs no rendering toolchain.

2. **Pixel parity (opt-in).** Render the three documents as Valhalla PDFs,
   rasterise them with ``pdftoppm`` and compare page 1/2 to the reference PDFs
   with SSIM ≥ 0.85, and assert page counts within ±10 % of 4 / 59 / 75. This
   requires a Chromium render backend, poppler (``pdftoppm`` / ``pdfinfo``) and
   scikit-image, none of which are test dependencies — so it is gated behind
   ``ARGUS_RUN_VISUAL=1`` and skips cleanly when the toolchain is absent. Run it
   on a render-capable host (the backend image / CI) to tune the CSS.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import jsonschema
import pytest
from src.reports.renderers.ragnarok_json import build_ragnarok_json, load_schema
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

from tests.visual._ragnarok_sample import (
    SAMPLE_PATH,
    load_sample_report_data,
    sample_context,
    sample_raw,
)

# Reference fixtures (acceptance targets) shipped beside the prompt.
_REF_DIR = SAMPLE_PATH.parent
_REFERENCES = {
    "fix_actions": (_REF_DIR / "Heimdall-Demo_heimdall.demo_2026-11-28_fix-actions.pdf", 59),
    "executive_summary": (_REF_DIR / "Heimdall-Demo_heimdall.demo_2026-11-28_executive-summary.pdf", 4),
    "full_report": (_REF_DIR / "Heimdall-Demo_heimdall.demo_2026-11-28_full-report.pdf", 75),
}
_SSIM_THRESHOLD = 0.85
_PAGE_TOLERANCE = 0.10


# ---------------------------------------------------------------------------
# Layer 1 — structural fidelity (no rendering toolchain)
# ---------------------------------------------------------------------------


def test_adapter_reproduces_sample_volume() -> None:
    raw = sample_raw()
    rd = load_sample_report_data()
    assert len(rd.findings) == len(raw["findings"]) == 55
    sev = raw["summary"]["bySeverity"]
    assert rd.summary.critical == sev["critical"]
    assert rd.summary.high == sev["high"]
    assert rd.summary.medium == sev["medium"]


def test_valhalla_render_has_all_sections_and_validates() -> None:
    rd = load_sample_report_data()
    projected = classify_for_tier(rd, ReportTier.VALHALLA)
    doc = build_ragnarok_json(projected, tier="valhalla", context=sample_context())

    # schema 2.1.0 (acceptance #3) — the reconstructed export must validate.
    schema = load_schema()
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert errors == [], [f"{list(e.path)}: {e.message}" for e in errors[:10]]

    # Valhalla unlocks every section the reference full report carries.
    assert len(doc["findings"]) == 55
    assert doc["frameworks"], "compliance frameworks present at Valhalla"
    assert doc["subdomains"] is not None, "subdomain appendix present at Valhalla"
    assert doc["darkWeb"] is not None, "dark-web exposures present at Valhalla"
    # Every Valhalla finding is full (not locked) and carries a weakness ID.
    for f in doc["findings"]:
        assert f["metadata"]["labels"]["locked"] is False
        assert f["ragnarok"]["weaknessId"].startswith("RGN-")


@pytest.mark.parametrize("tier", ["midgard", "asgard", "valhalla"])
def test_every_document_renders_html_for_the_sample(tier: str) -> None:
    """Each of the three documents renders non-trivial HTML from the reference
    dataset at every tier (the PDF is produced from this same HTML)."""
    from src.reports.bundle_enqueue import REPORT_DOCUMENTS
    from src.reports.renderers.ragnarok_html import render_document_html

    rt = {"midgard": ReportTier.MIDGARD, "asgard": ReportTier.ASGARD, "valhalla": ReportTier.VALHALLA}[tier]
    projected = classify_for_tier(load_sample_report_data(), rt)
    for doc in REPORT_DOCUMENTS:
        html = render_document_html(projected, tier=tier, document=doc, context=sample_context())
        assert html.lstrip().lower().startswith("<!doctype html") or "<html" in html.lower()
        assert "External Security Assessment" in html


# ---------------------------------------------------------------------------
# Layer 2 — pixel parity (opt-in, render-capable host only)
# ---------------------------------------------------------------------------


def _visual_enabled() -> bool:
    return os.environ.get("ARGUS_RUN_VISUAL") == "1"


def _require_visual_toolchain():
    if not _visual_enabled():
        pytest.skip("visual parity is opt-in; set ARGUS_RUN_VISUAL=1 on a render-capable host")
    np = pytest.importorskip("numpy")
    skimage = pytest.importorskip("skimage.metrics")
    if shutil.which("pdftoppm") is None or shutil.which("pdfinfo") is None:
        pytest.skip("poppler (pdftoppm/pdfinfo) not on PATH")
    return np, skimage


def _pdf_page_count(pdf: Path) -> int:
    out = subprocess.run(
        ["pdfinfo", str(pdf)], capture_output=True, text=True, check=True
    ).stdout
    for line in out.splitlines():
        if line.lower().startswith("pages:"):
            return int(line.split(":", 1)[1].strip())
    raise AssertionError(f"could not read page count from {pdf}")


def _rasterise_page(pdf: Path, page: int, out_dir: Path) -> Path:
    prefix = out_dir / f"{pdf.stem}-p{page}"
    subprocess.run(
        ["pdftoppm", "-png", "-r", "100", "-f", str(page), "-l", str(page), str(pdf), str(prefix)],
        capture_output=True, check=True,
    )
    pngs = sorted(out_dir.glob(f"{prefix.name}*.png"))
    assert pngs, f"pdftoppm produced no PNG for {pdf} page {page}"
    return pngs[0]


def _ssim(np, skimage, a: Path, b: Path) -> float:
    from PIL import Image

    ia = np.asarray(Image.open(a).convert("L"))
    ib = np.asarray(Image.open(b).convert("L"))
    h = min(ia.shape[0], ib.shape[0])
    w = min(ia.shape[1], ib.shape[1])
    ia, ib = ia[:h, :w], ib[:h, :w]
    return float(skimage.structural_similarity(ia, ib))


@pytest.mark.parametrize("document", ["executive_summary", "fix_actions", "full_report"])
def test_document_pdf_matches_reference(document: str) -> None:
    np, skimage = _require_visual_toolchain()
    from src.reports.bundle_enqueue import REPORT_DOCUMENTS
    from src.reports.renderers.ragnarok_html import render_document_pdf

    assert document in REPORT_DOCUMENTS
    reference, expected_pages = _REFERENCES[document]
    if not reference.exists():
        pytest.skip(f"reference fixture missing: {reference.name}")

    projected = classify_for_tier(load_sample_report_data(), ReportTier.VALHALLA)
    try:
        pdf_bytes = render_document_pdf(
            projected, tier="valhalla", document=document, context=sample_context()
        )
    except RuntimeError as exc:  # no Chromium render backend available
        pytest.skip(f"no PDF render backend: {exc}")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rendered = tmp / f"{document}.pdf"
        rendered.write_bytes(pdf_bytes)

        # Page count within ±10 % of the reference (acceptance #2).
        pages = _pdf_page_count(rendered)
        lo = expected_pages * (1 - _PAGE_TOLERANCE)
        hi = expected_pages * (1 + _PAGE_TOLERANCE)
        assert lo <= pages <= hi, (
            f"{document}: {pages} pages, expected ~{expected_pages} (±10%)"
        )

        # SSIM of the cover (p1) and first body page (p2) vs the reference.
        for page in (1, 2):
            if page > min(pages, expected_pages):
                continue
            score = _ssim(
                np, skimage,
                _rasterise_page(rendered, page, tmp),
                _rasterise_page(reference, page, tmp),
            )
            assert score >= _SSIM_THRESHOLD, (
                f"{document} page {page}: SSIM {score:.3f} < {_SSIM_THRESHOLD}"
            )
