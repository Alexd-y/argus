"""Customer download tier gate + document contract (§5.1 / acceptance #6)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

from src.api.schemas import Finding
from src.core.config import settings
from src.db.models import Report as ReportModel
from src.db.models import Scan as ScanModel
from src.reports.generators import ReportData, ReportSummary
from starlette.testclient import TestClient

_TENANT = settings.default_tenant_id
_SCAN = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
_REPORT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _report(tier: str) -> ReportModel:
    return ReportModel(
        id=_REPORT,
        tenant_id=_TENANT,
        scan_id=_SCAN,
        target="svalbard.ca",
        tier=tier,
        generation_status="ready",
        requested_formats=["pdf", "html", "json", "md", "csv"],
        summary={"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0},
        technologies=[],
        created_at=datetime.now(UTC),
    )


def _scan(scan_profile: str) -> ScanModel:
    return ScanModel(id=_SCAN, tenant_id=_TENANT, scan_profile=scan_profile)


def _report_data() -> ReportData:
    return ReportData(
        report_id=_REPORT,
        target="svalbard.ca",
        tenant_id=_TENANT,
        summary=ReportSummary(critical=1, high=0, medium=1, low=0, info=0),
        findings=[
            Finding(finding_id="idc", severity="critical", title="Critical RDP exposed", description="d", cwe="CWE-16", cvss=9.1),
            Finding(finding_id="idm", severity="medium", title="Medium verbose errors", description="d", cwe="CWE-200"),
        ],
        technologies=[],
    )


def _factory(report: ReportModel, scan: ScanModel):
    async def execute_mock(query: object, *a: object, **k: object) -> MagicMock:
        qstr = str(query).lower()
        r = MagicMock()
        if "from scans" in qstr or "scans." in qstr:
            r.scalar_one_or_none.return_value = scan
        else:
            r.scalar_one_or_none.return_value = report
        return r

    session = MagicMock()
    session.execute = AsyncMock(side_effect=execute_mock)
    session.commit = AsyncMock()
    session.__aenter__ = MagicMock(return_value=session)
    session.__aexit__ = MagicMock(return_value=None)

    @asynccontextmanager
    async def factory():
        yield session

    return factory


def _patches(report: ReportModel, scan: ScanModel):
    return (
        patch("src.api.routers.reports.async_session_factory", _factory(report, scan)),
        patch("src.api.routers.reports.resolve_scan_id_for_report", AsyncMock(return_value=_SCAN)),
        patch("src.api.routers.reports.set_session_tenant", AsyncMock()),
        patch(
            "src.api.routers.reports.build_report_export_payload",
            AsyncMock(return_value=(_report_data(), {})),
        ),
    )


def test_cross_tier_download_is_403(client: TestClient) -> None:
    # Report claims valhalla but the scan is a quick (midgard) scan → 403.
    report, scan = _report("valhalla"), _scan("quick")
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/download?format=html&document=full_report")
    assert resp.status_code == 403, resp.text


def test_pdf_without_document_is_400(client: TestClient) -> None:
    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/download?format=pdf")
    assert resp.status_code == 400, resp.text


def test_valid_tier_html_renders(client: TestClient) -> None:
    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/download?format=html&document=executive_summary")
    assert resp.status_code == 200, resp.text
    assert "External Security Assessment" in resp.text
    assert "Full Surface" in resp.text  # valhalla tier badge


def test_valid_tier_json_is_ragnarok_schema(client: TestClient) -> None:
    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/download?format=json")
    assert resp.status_code == 200, resp.text
    doc = json.loads(resp.content)
    assert doc["agent"]["schemaVersion"] == "2.1.0"
    assert len(doc["findings"]) == 2


def test_bundle_zip_contains_all_nine_files_with_backend(client: TestClient) -> None:
    """F6.1/F6.2 — with a PDF engine the ZIP is the full nine files incl. 3 PDFs."""
    import io as _io
    import zipfile

    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    # Mock the PDF engine at the render-once layer so the on-demand bundle produces
    # all three PDFs (the test environment has no real Chromium/WeasyPrint).
    pdf_patch = patch(
        "src.reports.ragnarok_bundle.render_document_pdf",
        return_value=b"%PDF-1.7\n%fake\n",
    )
    with p1, p2, p3, p4, pdf_patch:
        resp = client.get(f"/api/v1/reports/{_REPORT}/bundle.zip")
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/zip"
    names = zipfile.ZipFile(_io.BytesIO(resp.content)).namelist()
    assert len(names) == 9, names
    assert sum(n.endswith(".pdf") for n in names) == 3
    assert sum(n.endswith(".html") for n in names) == 3
    assert any(n.endswith("_report.json") for n in names)
    assert any(n.endswith("_report.md") for n in names)
    assert any(n.endswith("_findings.csv") for n in names)


def test_bundle_zip_503_without_pdf_backend(client: TestClient) -> None:
    """Rule 3 — a nine-file ZIP never contains six: no engine → 503, not a short ZIP."""
    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    no_pdf = patch(
        "src.reports.ragnarok_bundle.render_document_pdf",
        side_effect=RuntimeError("no engine"),
    )
    with p1, p2, p3, p4, no_pdf:
        resp = client.get(f"/api/v1/reports/{_REPORT}/bundle.zip")
    assert resp.status_code == 503, resp.text
    assert "pdf_backend_unavailable" in resp.text


def test_download_pdf_503_without_backend_never_html(client: TestClient) -> None:
    """F6.2 / REAL-PIPE-05 — a format=pdf request returns 503 pdf_backend_unavailable,
    never an HTML body with status 200."""
    report, scan = _report("valhalla"), _scan("deep")
    p1, p2, p3, p4 = _patches(report, scan)
    no_pdf = patch(
        "src.api.routers.reports._ragnarok_pdf",
        side_effect=RuntimeError("no engine"),
    )
    with p1, p2, p3, p4, no_pdf:
        resp = client.get(
            f"/api/v1/reports/{_REPORT}/download?format=pdf&document=full_report&regenerate=true"
        )
    assert resp.status_code == 503, resp.text
    assert "pdf_backend_unavailable" in resp.text
    assert "text/html" not in resp.headers.get("content-type", "")


def test_bundle_zip_cross_tier_is_403(client: TestClient) -> None:
    report, scan = _report("valhalla"), _scan("quick")
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/bundle.zip")
    assert resp.status_code == 403, resp.text


def test_gate_covers_legacy_and_xml_paths(client: TestClient) -> None:
    """The tier gate must not be bypassable via schema=argus-legacy or format=xml."""
    report, scan = _report("valhalla"), _scan("quick")  # bound tier = midgard
    for url in (
        f"/api/v1/reports/{_REPORT}/download?format=pdf&schema=argus-legacy",
        f"/api/v1/reports/{_REPORT}/download?format=xml",
    ):
        p1, p2, p3, p4 = _patches(report, scan)
        with p1, p2, p3, p4:
            resp = client.get(url)
        assert resp.status_code == 403, f"{url} -> {resp.status_code}: {resp.text}"


def test_missing_scan_is_403(client: TestClient) -> None:
    """EXP-DL-08 — fail closed: a report whose scan can no longer be resolved is 403,
    not served ungated (previously ``_tier_gate_or_403`` skipped the check)."""
    report = _report("valhalla")
    # Scan row lookup returns None → the entitlement gate denies the download.
    p1, p2, p3, p4 = _patches(report, None)  # type: ignore[arg-type]
    with p1, p2, p3, p4:
        resp = client.get(f"/api/v1/reports/{_REPORT}/download?format=json")
    assert resp.status_code == 403, resp.text


def test_internal_operator_format_rejected(client: TestClient) -> None:
    """REAL-PIPE-09 — the customer router must not serve internal operator formats
    (valhalla_sections.csv, valhalla_llm_*, verification_kit)."""
    report, scan = _report("valhalla"), _scan("deep")
    for fmt in ("valhalla_sections.csv", "valhalla_llm_manifest", "valhalla_verification_kit"):
        p1, p2, p3, p4 = _patches(report, scan)
        with p1, p2, p3, p4:
            resp = client.get(f"/api/v1/reports/{_REPORT}/download?format={fmt}")
        assert resp.status_code == 400, f"{fmt} -> {resp.status_code}: {resp.text}"


def test_generate_bundle_off_tier_is_403(client: TestClient) -> None:
    """REAL-PIPE-10 — POST /reports/generate may not render another tier than the
    scan's own (a quick scan can never generate a Valhalla bundle)."""
    report, scan = _report("midgard"), _scan("quick")  # entitled tier = midgard
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.post(
            "/api/v1/reports/generate",
            json={"scan_id": _SCAN, "tier": "valhalla", "format": "json"},
        )
    assert resp.status_code == 403, resp.text


def test_generate_by_report_id_off_tier_is_403(client: TestClient) -> None:
    """The gate keys off the SAME record the service loads (report_id wins), so a
    Valhalla render for a report whose scan is a quick (midgard) scan is 403."""
    report, scan = _report("valhalla"), _scan("quick")  # entitled tier = midgard
    p1, p2, p3, p4 = _patches(report, scan)
    with p1, p2, p3, p4:
        resp = client.post(
            "/api/v1/reports/generate",
            json={"report_id": _REPORT, "tier": "valhalla", "format": "json"},
        )
    assert resp.status_code == 403, resp.text


def test_generate_scan_id_report_id_mismatch_is_403(client: TestClient) -> None:
    """A caller may not pass an entitled scan_id alongside a report_id that resolves
    to a different scan (authz field-mismatch / TOCTOU): the mismatch is rejected."""
    report, scan = _report("midgard"), _scan("quick")
    p1, p2, p3, p4 = _patches(report, scan)  # resolve_scan_id_for_report -> _SCAN
    with p1, p2, p3, p4:
        resp = client.post(
            "/api/v1/reports/generate",
            json={"scan_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
                  "report_id": _REPORT, "tier": "midgard", "format": "json"},
        )
    assert resp.status_code == 403, resp.text


def _scans_factory(scan: ScanModel):
    async def execute_mock(query: object, *a: object, **k: object) -> MagicMock:
        r = MagicMock()
        r.scalar_one_or_none.return_value = scan
        return r

    session = MagicMock()
    session.execute = AsyncMock(side_effect=execute_mock)
    session.commit = AsyncMock()
    session.add = MagicMock()

    @asynccontextmanager
    async def factory():
        yield session

    return factory


def test_scan_generate_off_tier_is_403(client: TestClient) -> None:
    """REAL-PIPE-10 / EXP-DL-08 — POST /scans/{id}/reports/generate must not create
    an off-tier Report row (a quick scan can never spawn a Valhalla report)."""
    scan = _scan("quick")  # entitled tier = midgard
    with (
        patch("src.api.routers.scans.async_session_factory", _scans_factory(scan)),
        patch("src.api.routers.scans.set_session_tenant", AsyncMock()),
    ):
        resp = client.post(
            f"/api/v1/scans/{_SCAN}/reports/generate",
            json={"type": "valhalla", "formats": ["json"]},
        )
    assert resp.status_code == 403, resp.text
