"""§12.5 evidence-binding unit tests — pure planning + idempotent materializer."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from src.reports.evidence_binding import (
    evidence_gap_labels,
    materialize_evidence_bindings,
    plan_bindings,
)
from src.reports.evidence_materializer import build_evidence_id

_TENANT = "11111111-1111-1111-1111-111111111111"
_SCAN = "22222222-2222-2222-2222-222222222222"


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)


class _FakeSession:
    """Routes selects by table name; captures added rows; counts commits."""

    def __init__(self, findings=(), tool_runs=(), evidences=()):
        self.findings = list(findings)
        self.tool_runs = list(tool_runs)
        self.evidences = list(evidences)
        self.added = []
        self.commits = 0

    async def execute(self, stmt):
        text = str(stmt)
        if "tool_runs" in text:
            return _Result(self.tool_runs)
        if "findings" in text:
            return _Result(self.findings)
        if "evidence" in text:
            return _Result(self.evidences)
        raise AssertionError(f"unexpected stmt: {text[:80]}")

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        self.commits += 1


def _finding(fid: str, refs: list[str]):
    return SimpleNamespace(id=fid, evidence_refs=refs)


def _run(rid: str, key: str | None = None, name: str = "nmap_tcp_top"):
    return SimpleNamespace(id=rid, output_object_key=key, tool_name=name)


def test_plan_bindings_resolves_refs_to_tool_runs():
    findings = [
        _finding("f1", ["run-1", "sha256:abc"]),
        _finding("f2", ["run-2"]),
        _finding("f3", []),
    ]
    runs = [_run("run-1", "artifacts/run-1.txt"), _run("run-2")]
    plan = plan_bindings(findings, runs)
    assert [(b.finding_id, b.tool_run_id) for b in plan] == [("f1", "run-1"), ("f2", "run-2")]
    assert plan[0].object_key == "artifacts/run-1.txt"
    # No MinIO upload → deterministic inline marker keeps object_key NOT NULL.
    assert plan[1].object_key == "toolrun-inline://run-2"


def test_plan_bindings_empty_when_no_refs_match():
    plan = plan_bindings([_finding("f1", ["hash-only"])], [_run("run-1")])
    assert plan == []


def test_gap_labels_bound_and_missing():
    findings = [_finding("f1", ["run-1"]), _finding("f2", [])]
    labels = evidence_gap_labels(findings, {"f1": 2})
    assert labels[0] == {
        "finding_id": "f1",
        "bound": True,
        "n_bound": 2,
        "label": "evidence_bound",
    }
    assert labels[1]["label"] == "evidence_missing"
    assert labels[1]["bound"] is False


@pytest.mark.asyncio
async def test_materialize_creates_idempotent_rows():
    session = _FakeSession(
        findings=[_finding("f1", ["run-1"])],
        tool_runs=[_run("run-1", "artifacts/run-1.txt")],
        evidences=[],
    )
    summary = await materialize_evidence_bindings(session, _TENANT, _SCAN)
    assert summary["planned"] == 1
    assert summary["created"] == 1
    assert summary["findings_without_evidence"] == 0
    assert summary["labels"][0]["label"] == "evidence_bound"
    assert session.commits == 1
    row = session.added[0]
    assert row.id == build_evidence_id(_SCAN, "f1", "artifacts/run-1.txt")
    assert row.finding_id == "f1"
    assert row.tool_run_id == "run-1"
    assert row.kind == "raw_output"
    # Idempotency: pair now exists → second run creates nothing, no commit.
    session.evidences.append(row)
    summary2 = await materialize_evidence_bindings(session, _TENANT, _SCAN)
    assert summary2["created"] == 0
    assert session.commits == 1


@pytest.mark.asyncio
async def test_materialize_counts_existing_evidence_as_bound():
    existing = SimpleNamespace(finding_id="f1", tool_run_id="run-1")
    session = _FakeSession(
        findings=[_finding("f1", ["run-1"])],
        tool_runs=[_run("run-1", None)],
        evidences=[existing],
    )
    summary = await materialize_evidence_bindings(session, _TENANT, _SCAN)
    assert summary["planned"] == 1
    assert summary["created"] == 0
    assert summary["findings_without_evidence"] == 0
    assert session.commits == 0
