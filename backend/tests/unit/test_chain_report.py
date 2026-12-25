"""Unit tests for :mod:`src.reports.chain_report` (§9.4, offline suite).

Pure section-building tests over in-memory :class:`ChainStep` rows plus
fail-open collection/projection checks. No DB, no network.
"""

from __future__ import annotations

from unittest.mock import patch

from src.db.models import ChainStep
from src.reports.chain_report import (
    ChainReportSection,
    build_chain_sections,
    chain_sections_for_template_context,
    collect_chain_sections,
)

_SCAN = "11111111-1111-1111-1111-111111111111"
_TENANT = "22222222-2222-2222-2222-222222222222"


def _row(
    chain_id: str = "c1",
    step_id: str = "s1",
    status: str = "done",
    mitre: str | None = None,
    phase: str = "recon",
    depth: int = 0,
    tool: str = "nuclei",
    excerpt: str = "",
    error: str | None = None,
    template_id: str | None = "t1",
) -> ChainStep:
    step: dict = {
        "step_id": step_id,
        "phase": phase,
        "depth": depth,
        "hypothesis": f"hyp-{step_id}",
        "tool": tool,
        "expected_evidence": f"ev-{step_id}",
    }
    if excerpt:
        step["output_excerpt"] = excerpt
    return ChainStep(
        tenant_id=_TENANT,
        scan_id=_SCAN,
        chain_id=chain_id,
        template_id=template_id,
        phase=phase,
        depth=depth,
        step=step,
        mitre_technique=mitre,
        status=status,
        error=error,
    )


# ---------------------------------------------------------------------------
# Section building (pure)
# ---------------------------------------------------------------------------


def test_heatmap_projects_onto_kill_chain_vocab():
    rows = [
        _row(step_id="a", status="done", mitre="T1190", phase="vuln_analysis"),
        _row(step_id="b", status="done", mitre="T1059", depth=1, phase="exploitation"),
        _row(step_id="c", status="done", mitre="X9999", depth=2, phase="post_exploitation"),
    ]
    (section,) = build_chain_sections(rows)
    assert section.attck_heatmap == {"execution": 1, "initial_access": 1}
    assert section.attck_other_techniques == ["X9999"]


def test_summary_counts_and_phase_coverage():
    rows = [
        _row(step_id="a", status="done", phase="recon"),
        _row(step_id="b", status="done", depth=1, phase="recon"),
        _row(step_id="c", status="failed", depth=2, phase="exploitation", error="boom"),
        _row(step_id="d", status="skipped", depth=3, phase="post_exploitation"),
    ]
    (section,) = build_chain_sections(rows)
    assert "2/4 steps done" in section.summary
    assert "1 failed" in section.summary
    assert "1 skipped" in section.summary
    assert section.phases_covered == {"recon": 2}  # only done steps count
    failed_row = next(s for s in section.steps if s.step_id == "c")
    assert failed_row.error == "boom"
    skipped_row = next(s for s in section.steps if s.step_id == "d")
    assert skipped_row.status == "skipped"


def test_steps_ordered_by_depth_then_id():
    rows = [
        _row(step_id="s_deep", depth=2),
        _row(step_id="s_root", depth=0),
        _row(step_id="s_mid", depth=1),
    ]
    (section,) = build_chain_sections(rows)
    assert [s.step_id for s in section.steps] == ["s_root", "s_mid", "s_deep"]


def test_excerpt_capped_and_skip_reason_survives():
    rows = [
        _row(step_id="a", status="done", excerpt="x" * 5000),
        _row(step_id="b", status="skipped", tool="chisel"),
    ]
    rows[1].step["skip_reason"] = "tool_unavailable"
    (section,) = build_chain_sections(rows)
    done = next(s for s in section.steps if s.step_id == "a")
    assert len(done.output_excerpt) == 400
    skipped = next(s for s in section.steps if s.step_id == "b")
    assert skipped.skip_reason == "tool_unavailable"


def test_multiple_chains_grouped_and_sorted():
    rows = [
        _row(chain_id="c_b", step_id="b1"),
        _row(chain_id="c_a", step_id="a1"),
    ]
    sections = build_chain_sections(rows)
    assert [s.chain_id for s in sections] == ["c_a", "c_b"]


def test_remediation_only_for_done_steps():
    rows = [
        _row(step_id="a", status="done", excerpt="HTTP 200 root"),
        _row(step_id="b", status="failed"),
        _row(step_id="c", status="skipped"),
    ]
    (section,) = build_chain_sections(rows)
    assert len(section.remediation) == 1
    line = section.remediation[0]
    assert "recon" in line and "hyp-a" in line and "nuclei" in line
    assert "HTTP 200 root" in line


def test_template_budget_lookup_patched():
    class _Tpl:
        budget_max_steps = 18

    class _Reg:
        def get(self, chain_id):
            return _Tpl() if chain_id == "c1" else None

    with patch("src.orchestration.chain_templates.get_signed_chain_registry", return_value=_Reg()):
        (section,) = build_chain_sections([_row()])
    assert section.budget_max_steps == 18


def test_template_budget_fail_open():
    with patch("src.orchestration.chain_templates.get_signed_chain_registry", return_value=None):
        (section,) = build_chain_sections([_row()])
    assert section.budget_max_steps is None


# ---------------------------------------------------------------------------
# Collection (fail-open) + template-context projection
# ---------------------------------------------------------------------------


class _Res:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return self._rows


class _Sess:
    def __init__(self, rows=None, exc=None):
        self._rows = rows or []
        self._exc = exc

    async def execute(self, stmt):
        if self._exc is not None:
            raise self._exc
        return _Res(self._rows)


async def test_collect_builds_sections():
    rows = [_row(chain_id="c1", step_id="a", mitre="T1595")]
    sections = await collect_chain_sections(_Sess(rows=rows), _TENANT, _SCAN)
    assert len(sections) == 1
    assert sections[0].attck_heatmap == {"reconnaissance": 1}


async def test_collect_fail_open_on_db_error():
    sections = await collect_chain_sections(_Sess(exc=RuntimeError("db down")), _TENANT, _SCAN)
    assert sections == []


def test_premium_gating_of_remediation():
    (section,) = build_chain_sections([_row(status="done", excerpt="ok")])
    assert section.remediation  # built for every tier at the data layer

    free = chain_sections_for_template_context([section], "midgard")[0]
    assert free["remediation"] == []
    assert free["steps"]  # narrative + heat-map stay on the free tier

    for tier in ("asgard", "valhalla"):
        paid = chain_sections_for_template_context([section], tier)[0]
        assert paid["remediation"] == section.remediation

    unknown = chain_sections_for_template_context([section], "bronze")[0]
    assert unknown["remediation"] == []


def test_chain_report_section_model_defaults():
    section = ChainReportSection(chain_id="c1")
    assert section.steps == []
    assert section.attck_heatmap == {}
    assert section.remediation == []
