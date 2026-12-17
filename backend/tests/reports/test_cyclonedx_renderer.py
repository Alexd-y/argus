"""S2 — Tests for :mod:`src.reports.cyclonedx_renderer` (CycloneDX v1.5).

Coverage:
    * BOM shape (bomFormat / specVersion / version).
    * Findings -> vulnerabilities (severity mapping, CWE, CVE-id extraction).
    * Technologies -> components (dedup + sorted).
    * Determinism: same input -> byte-identical output; keys sorted.
    * merge_sbom: external SBOM components merged + deduped, fail-soft.
    * Enum/MIME/extension wiring (no KeyError for the new format).
    * ReportService._render_format dispatches CYCLONEDX to the renderer.
"""

from __future__ import annotations

import json

from src.api.schemas import Finding, ReportSummary
from src.reports.cyclonedx_renderer import (
    CYCLONEDX_BOM_FORMAT,
    CYCLONEDX_SPEC_VERSION,
    build_cyclonedx_payload,
    generate_cyclonedx,
    merge_sbom,
)
from src.reports.generators import ReportData
from src.reports.report_bundle import (
    ReportFormat,
    file_extension_for,
    mime_type_for,
)


def _summary() -> ReportSummary:
    return ReportSummary(
        critical=0, high=0, medium=0, low=0, info=0,
        technologies=[], sslIssues=0, headerIssues=0, leaksFound=False,
    )


def _data(*, findings=None, technologies=None, target="https://x.test") -> ReportData:
    return ReportData(
        report_id="r-1",
        target=target,
        summary=_summary(),
        findings=findings or [],
        technologies=technologies or [],
        scan_id="scan-1",
        tenant_id="tenant-1",
    )


class TestBomShape:
    def test_top_level_fields(self):
        p = build_cyclonedx_payload(_data())
        assert p["bomFormat"] == CYCLONEDX_BOM_FORMAT == "CycloneDX"
        assert p["specVersion"] == CYCLONEDX_SPEC_VERSION == "1.5"
        assert p["version"] == 1
        assert p["metadata"]["component"]["type"] == "application"

    def test_empty_report_has_no_vulns_key(self):
        p = build_cyclonedx_payload(_data())
        assert "vulnerabilities" not in p
        assert "components" not in p


class TestVulnerabilities:
    def test_finding_becomes_vulnerability(self):
        f = Finding(severity="high", title="XSS", description="reflected", cwe="CWE-79", cvss=7.5)
        p = build_cyclonedx_payload(_data(findings=[f]))
        v = p["vulnerabilities"][0]
        assert v["ratings"][0]["severity"] == "high"
        assert v["ratings"][0]["method"] == "CVSSv3"
        assert v["ratings"][0]["score"] == 7.5
        assert v["cwes"] == [79]
        assert v["affects"][0]["ref"] == p["metadata"]["component"]["bom-ref"]

    def test_severity_mapping(self):
        cases = {"critical": "critical", "high": "high", "medium": "medium",
                 "low": "low", "info": "info"}
        for sev, expected in cases.items():
            f = Finding(severity=sev, title="t", description="")
            p = build_cyclonedx_payload(_data(findings=[f]))
            assert p["vulnerabilities"][0]["ratings"][0]["severity"] == expected

    def test_cve_id_extracted_from_title(self):
        f = Finding(severity="high", title="requests SSRF CVE-2021-1234", description="")
        p = build_cyclonedx_payload(_data(findings=[f]))
        assert p["vulnerabilities"][0]["id"] == "CVE-2021-1234"

    def test_no_cvss_still_emits_severity_rating(self):
        f = Finding(severity="medium", title="t", description="")
        p = build_cyclonedx_payload(_data(findings=[f]))
        rating = p["vulnerabilities"][0]["ratings"][0]
        assert rating["severity"] == "medium"
        assert "score" not in rating


class TestComponents:
    def test_technologies_become_components(self):
        p = build_cyclonedx_payload(_data(technologies=["nginx", "nginx", "react"]))
        names = [c["name"] for c in p["components"]]
        assert names == ["nginx", "react"]  # deduped + sorted
        assert all(c["type"] == "library" for c in p["components"])


class TestDeterminism:
    def test_byte_identical(self):
        f = Finding(severity="high", title="XSS", description="x", cwe="CWE-79", cvss=7.5)
        d = _data(findings=[f], technologies=["b", "a"])
        assert generate_cyclonedx(d) == generate_cyclonedx(d)

    def test_valid_json_and_sorted_keys(self):
        f = Finding(severity="high", title="t", description="")
        out = generate_cyclonedx(_data(findings=[f]))
        parsed = json.loads(out)
        assert list(parsed.keys()) == sorted(parsed.keys())


class TestMergeSbom:
    def test_merges_and_dedups(self):
        p = build_cyclonedx_payload(_data(technologies=["nginx"]))
        existing_ref = p["components"][0]["bom-ref"]
        sbom = {"components": [
            {"bom-ref": "pkg:pypi/requests@2.0", "name": "requests", "type": "library"},
            {"bom-ref": existing_ref, "name": "nginx", "type": "library"},  # dup
        ]}
        merged = merge_sbom(p, sbom)
        refs = [c["bom-ref"] for c in merged["components"]]
        assert "pkg:pypi/requests@2.0" in refs
        assert refs.count(existing_ref) == 1  # not duplicated

    def test_fail_soft_on_garbage(self):
        p = build_cyclonedx_payload(_data())
        assert merge_sbom(p, {}) is p
        assert merge_sbom(p, {"components": "nope"}) is p
        assert merge_sbom(p, None) is p  # type: ignore[arg-type]

    def test_generate_with_sbom_kwarg(self):
        f = Finding(severity="high", title="t", description="")
        sbom = {"components": [{"bom-ref": "pkg:npm/lodash@4", "name": "lodash", "type": "library"}]}
        out = generate_cyclonedx(_data(findings=[f]), sbom=sbom)
        parsed = json.loads(out)
        assert any(c["name"] == "lodash" for c in parsed["components"])


class TestBundleWiring:
    def test_mime_and_extension_no_keyerror(self):
        assert "cyclonedx" in mime_type_for(ReportFormat.CYCLONEDX)
        assert file_extension_for(ReportFormat.CYCLONEDX) == "cdx.json"

    def test_enum_member_exists(self):
        assert ReportFormat.CYCLONEDX.value == "cyclonedx"

    def test_render_format_dispatches_cyclonedx(self):
        # The dispatch branch in ReportService._render_format should route
        # CYCLONEDX to generate_cyclonedx. We exercise it through a minimal
        # ReportService with a CYCLONEDX format (no DB needed for _render_format).
        from src.reports.report_bundle import ReportTier
        from src.reports.report_service import ReportService

        svc = ReportService()
        f = Finding(severity="high", title="t", description="")
        out = svc._render_format(
            _data(findings=[f]), fmt=ReportFormat.CYCLONEDX, tier=ReportTier.MIDGARD
        )
        parsed = json.loads(out)
        assert parsed["bomFormat"] == "CycloneDX"
