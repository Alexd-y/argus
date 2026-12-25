"""Part III Phase U — snapshot completeness + evidence chain (R-13…R-19)."""

from __future__ import annotations

from datetime import UTC, datetime

from src.reports.report_document import (
    ReportEvidenceRef,
    ReportFinding,
    ReportToolRun,
    build_report_document,
)
from src.reports.snapshot_builder import build_snapshot_from_report_data
from src.reports.snapshot_completeness_gate import (
    evidence_blockers,
    finding_chain_blockers,
    is_pseudo_evidence,
    limitations_blockers,
    passport_blockers,
    snapshot_release_blockers,
    tool_run_blockers,
)

_TS = datetime(2026, 1, 1, tzinfo=UTC)


def _full_doc(**over):
    kw = {
        "scan_id": "s1",
        "tenant_id": "t1",
        "target": "https://target.example",
        "execution_mode": "production",
        "scan_profile": "deep",
        "resolved_scan_mode": "standard",
        "started_at": "2026-01-01T00:00:00Z",
        "registry_versions": {"tools": "t-v1"},
        "scope_summary": {"in_scope": ["target.example"]},
        "generated_at": _TS,
    }
    kw.update(over)
    return build_report_document(**kw)


# --------------------------------------------------------------------------- R-13
def test_snapshot_passport_required_fields():
    empty = build_report_document(scan_id="s", tenant_id="t", target="x", generated_at=_TS)
    problems = passport_blockers(empty)
    assert any("execution_mode" in p for p in problems)
    assert any("registry_versions" in p for p in problems)
    # A filled passport passes.
    assert passport_blockers(_full_doc()) == []


# --------------------------------------------------------------------------- R-14
def test_limitations_nonempty_when_coverage_gate_failed():
    doc = _full_doc(wstg={"coverage_gate_passed": False}, limitations=[])
    assert any("R-14" in p for p in limitations_blockers(doc))
    ok = _full_doc(wstg={"coverage_gate_passed": False}, limitations=["WSTG coverage 2% only"])
    assert limitations_blockers(ok) == []


# --------------------------------------------------------------------------- R-15
def test_tool_run_requires_timing_and_artifact():
    bad = _full_doc(
        tool_runs=[ReportToolRun(tool_run_id="TR-1", tool_name="nmap", status="success")]
    )
    problems = tool_run_blockers(bad)
    assert any("timing" in p for p in problems)
    assert any("completed_no_output" in p for p in problems)
    good = _full_doc(
        tool_runs=[
            ReportToolRun(
                tool_run_id="TR-1",
                tool_name="nmap",
                status="success",
                started_at="2026-01-01T00:00:00Z",
                finished_at="2026-01-01T00:01:00Z",
                raw_artifact_ref="minio://k1",
            )
        ]
    )
    assert tool_run_blockers(good) == []


# --------------------------------------------------------------------------- R-16
def test_evidence_reference_requires_hash_and_timestamp():
    bad = _full_doc(evidence_references=[ReportEvidenceRef(evidence_id="E-1", object_key="k1")])
    problems = evidence_blockers(bad)
    assert any("sha256" in p for p in problems)
    assert any("collected_at_utc" in p for p in problems)
    good = _full_doc(
        evidence_references=[
            ReportEvidenceRef(
                evidence_id="E-1",
                object_key="k1",
                sha256="a" * 64,
                collected_at_utc="2026-01-01T00:00:00Z",
            )
        ]
    )
    assert evidence_blockers(good) == []


# --------------------------------------------------------------------------- R-17
def test_pseudo_evidence_caps_verification_status():
    assert is_pseudo_evidence("tool:testssl")
    assert is_pseudo_evidence("recon:asnmap")
    assert not is_pseudo_evidence("minio://argus/poc/F-1.json")

    # Build via snapshot_builder from a finding whose only evidence is pseudo.
    class _F:
        finding_id = "F-1"
        title = "TLS misconfig"
        severity = "high"
        cwe = "CWE-295"
        description = "d"
        validation_status = "validated"
        confidence = "confirmed"
        evidence_refs = ["tool:testssl"]
        proof_of_concept = None

    class _RD:
        findings = [_F()]
        evidence = []
        technologies = []
        target = "https://target.example"
        scan_id = "s1"
        tenant_id = "t1"

    doc = build_snapshot_from_report_data(_RD(), scan_meta={"scan_id": "s1"})
    f = doc.findings[0]
    assert f.verification_status == "suspected"  # capped, not confirmed
    assert f.downgrade_reason and "R-17" in f.downgrade_reason
    # And the gate flags a provable finding that slipped through with only pseudo evidence.
    provable = _full_doc(
        findings=[
            ReportFinding(
                finding_id="F-9",
                title="x",
                severity="high",
                verification_status="confirmed",
                evidence_ids=["tool:testssl"],
                validator_id="testssl",
            )
        ],
        evidence_references=[ReportEvidenceRef(evidence_id="tool:testssl")],
    )
    assert provable.findings[0].verification_status == "confirmed"
    assert any("R-17" in p for p in finding_chain_blockers(provable))


# --------------------------------------------------------------------------- R-18
def test_finding_requires_tool_run_link():
    broken = _full_doc(
        findings=[
            ReportFinding(
                finding_id="F-1",
                title="x",
                severity="medium",
                verification_status="suspected",
                evidence_ids=["minio://k1"],
            )
        ]
    )
    assert any("R-18" in p for p in finding_chain_blockers(broken))
    linked = _full_doc(
        findings=[
            ReportFinding(
                finding_id="F-1",
                title="x",
                severity="medium",
                verification_status="suspected",
                evidence_ids=["minio://k1"],
                tool_run_id="TR-1",
            )
        ]
    )
    assert not any("R-18" in p for p in finding_chain_blockers(linked))


# --------------------------------------------------------------------------- R-19
def test_snapshot_preserves_cvss_and_owasp():
    class _F:
        finding_id = "F-1"
        title = "SQLi"
        severity = "high"
        cwe = "CWE-89"
        description = "d"
        validation_status = "validated"
        confidence = "confirmed"
        evidence_refs = ["k1"]
        proof_of_concept = {"payload": "x"}
        cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
        cvss_score = 5.3
        owasp_category = "A03:2021"
        source_tool = "sqlmap"

    class _RD:
        findings = [_F()]
        evidence = [{"finding_id": "F-1", "object_key": "k1", "kind": "artifact"}]
        technologies = []
        target = "https://target.example"
        scan_id = "s1"
        tenant_id = "t1"

    doc = build_snapshot_from_report_data(_RD(), scan_meta={"scan_id": "s1"})
    f = doc.findings[0]
    # CVSS / vector / OWASP must survive the transfer into the snapshot (no degradation).
    assert f.cvss_score == 5.3
    assert f.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
    assert f.owasp_category.startswith("A03")


def test_snapshot_release_blockers_aggregates():
    empty = build_report_document(scan_id="s", tenant_id="t", target="x", generated_at=_TS)
    problems = snapshot_release_blockers(empty)
    assert any("R-13" in p for p in problems)


def test_evidence_row_carries_sha256_and_timestamp_r16():
    """R-16: the persisted evidence row already stores a sha256 + created_at; the
    report collector must carry them forward so the snapshot evidence ref is not blank."""
    from types import SimpleNamespace

    from src.reports.data_collector import EvidenceRowData
    from src.reports.snapshot_builder import _map_evidence

    ev = EvidenceRowData(
        finding_id="f1",
        object_key="t/s/poc/x.json",
        description="poc",
        sha256="deadbeef",
        created_at=datetime(2026, 11, 2, tzinfo=UTC),
        kind="parsed",
        content_type="application/json",
    )
    refs = _map_evidence(SimpleNamespace(evidence=[ev]))
    assert refs[0].sha256 == "deadbeef"
    assert refs[0].collected_at_utc
    assert not evidence_blockers(SimpleNamespace(evidence_references=refs))


def test_finding_validator_falls_back_to_poc_tool_r18():
    """R-18: a medium+ finding with no validator column still traces to its PoC's
    producer tool (sqlmap/dalfox/…) instead of blanking the evidence chain."""
    from types import SimpleNamespace

    from src.reports.snapshot_builder import _map_finding

    finding = SimpleNamespace(
        cwe="CWE-89",
        severity="medium",
        title="SQLi",
        description="d",
        validator_id=None,
        tool_name=None,
        source_tool=None,
        tool_run_id=None,
        raw_artifact_ref=None,
        proof_of_concept={"tool": "sqlmap"},
        evidence_ids=["t/s/poc/x.json"],
        finding_id="f1",
        verification_status="confirmed",
    )
    rf = _map_finding(finding, 0)
    assert rf.validator_id == "sqlmap"
    assert not [b for b in finding_chain_blockers(SimpleNamespace(findings=[rf])) if "R-18" in b]


def test_snapshot_coerces_datetime_passport_timestamps():
    """R-13: a raw datetime started_at/completed_at (ORM created_at) must be coerced to
    a string — ReportDocumentV1 types them str|None with extra='forbid', so a datetime
    raised a ValidationError that killed the whole snapshot build (no PDF, ledger error)."""
    from types import SimpleNamespace

    from src.reports.snapshot_builder import build_snapshot_from_report_data

    rd = SimpleNamespace(
        scan_id="s1",
        tenant_id="t1",
        target="https://x",
        created_at=datetime(2026, 11, 2, tzinfo=UTC),
        findings=[],
        evidence=[],
        tool_runs=[],
        timeline=[],
        dark_web_monitoring=None,
        valhalla_context=SimpleNamespace(wstg_coverage={}),
    )
    doc = build_snapshot_from_report_data(
        rd,
        scan_meta={
            "tier": "valhalla",
            "started_at": datetime(2026, 11, 2, 8, tzinfo=UTC),
            "completed_at": datetime(2026, 11, 2, 9, tzinfo=UTC),
        },
    )
    assert isinstance(doc.started_at, str)
    assert isinstance(doc.completed_at, str)


def test_scan_meta_passport_is_release_gate_clean():
    """The gate builds its snapshot from _scan_meta_for_snapshot; its passport must
    satisfy R-13 (scalars + dicts) and R-14 (limitations) with real, well-typed values."""
    from types import SimpleNamespace

    from src.reports import report_pipeline as rp

    scan_row = SimpleNamespace(
        scan_profile="full",
        resolved_scan_mode="deep",
        execution_mode="production",
        quick_profile=None,
        nuclei_profile=None,
        created_at=datetime(2026, 11, 2, tzinfo=UTC),
        tool_registry_version="t3",
        payload_registry_version="p7",
        prompt_registry_version="pr2",
    )
    built = SimpleNamespace(
        scan_report_data=SimpleNamespace(scan=scan_row), ai_section_results={}, template_context={}
    )
    rd = SimpleNamespace(
        target="https://svalbard.ca", created_at=datetime(2026, 11, 2, 9, tzinfo=UTC)
    )
    meta = rp._scan_meta_for_snapshot(built, rd, "s1", "t1")
    assert isinstance(meta["started_at"], str)
    assert meta["registry_versions"] and meta["scope_summary"]
    assert meta["limitations"] and all(isinstance(x, str) for x in meta["limitations"])


def test_finding_validator_from_provenance_source_tool_r18():
    """R-18: the producing tool recorded at finding creation (provenance.source_tool)
    flows ORM→FindingRow→schema Finding→snapshot so a medium+ finding traces to a
    validator — no dedicated tool_run_id column, no migration."""
    from types import SimpleNamespace

    from src.reports.data_collector import FindingRow
    from src.reports.generators import _finding_row_to_schema
    from src.reports.snapshot_builder import _map_finding

    fr = FindingRow(
        id="f1",
        tenant_id="t",
        scan_id="s",
        severity="high",
        title="SQLi",
        proof_of_concept=None,
        provenance={"source_tool": "sqlmap"},
        evidence_refs=["t/s/poc/x.json"],
    )
    schema_f = _finding_row_to_schema(fr)
    assert schema_f.provenance == {"source_tool": "sqlmap"}
    rf = _map_finding(schema_f, 0)
    assert rf.validator_id == "sqlmap"
    assert not [b for b in finding_chain_blockers(SimpleNamespace(findings=[rf])) if "R-18" in b]
