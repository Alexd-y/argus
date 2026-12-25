"""Unit tests for :mod:`src.orchestration.chain_builder` (§9, offline suite).

Covers the plan/persist/execute/resume lifecycle with fakes only: no DB, no
docker, no network. The LLM combine hook (§9.2) is exercised through both the
valid-JSON and the fail-open fallback paths.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import src.orchestration.chain_builder as cb
from src.db.models import ChainStep
from src.orchestration.chain_templates import ChainTemplate, ChainTemplateStep

_SCAN = "11111111-1111-1111-1111-111111111111"
_TENANT = "22222222-2222-2222-2222-222222222222"
_TARGET = "http://target.local:8080"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


def _step(step_id: str, tool: str, depth: int = 0, mitre: str | None = None) -> ChainTemplateStep:
    return ChainTemplateStep(
        step_id=step_id,
        phase="recon",
        depth=depth,
        hypothesis=f"hypothesis-{step_id}",
        tool=tool,
        expected_evidence=f"evidence-{step_id}",
        fallback=None,
        mitre_technique=mitre,
    )


def _template(chain_id: str = "t1", budget: int = 5) -> ChainTemplate:
    return ChainTemplate(
        chain_id=chain_id,
        version=1,
        title="test chain",
        description="unit-test template",
        phases=("recon", "vuln_analysis"),
        budget_max_steps=budget,
        budget_soft=True,
        steps=(_step("s1", "nuclei"), _step("s2", "chisel", depth=1, mitre="T1090")),
    )


class _FakeRegistry:
    """Minimal stand-in for :class:`ChainTemplateRegistry`."""

    def __init__(self, templates: list[ChainTemplate], available_tools: set[str]) -> None:
        self._templates = {t.chain_id: t for t in templates}
        self._available = available_tools

    def get(self, chain_id: str):
        return self._templates.get(chain_id)

    def all_templates(self):
        return tuple(self._templates.values())

    def resolve_tool(self, tool_id: str):
        return object() if tool_id in self._available else None


class _FakeResult:
    def __init__(self, rows: list) -> None:
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)


class _FakeSession:
    def __init__(self, store: list) -> None:
        self._store = store

    async def execute(self, stmt):
        # Route by target table so steer (scan_events) and chain (chain_steps)
        # rows can coexist in one fake store (§12.6 tests).
        if "scan_events" in str(stmt):
            return _FakeResult([r for r in self._store if getattr(r, "event", None) == "steer"])
        return _FakeResult([r for r in self._store if isinstance(r, ChainStep)])

    def add_all(self, objs):  # SQLAlchemy add_all is sync
        self._store.extend(objs)

    async def commit(self):
        return None


class _FakeFactory:
    """Session factory sharing one row store across sessions (plan → execute)."""

    def __init__(self) -> None:
        self.store: list[ChainStep] = []

    def __call__(self):
        store = self.store

        class _Ctx:
            async def __aenter__(self):
                return _FakeSession(store)

            async def __aexit__(self, *exc):
                return False

        return _Ctx()


def _builder(factory: _FakeFactory, **kwargs) -> cb.ChainBuilder:
    return cb.ChainBuilder(
        scan_id=_SCAN,
        tenant_id=_TENANT,
        target=_TARGET,
        session_factory=factory,
        **kwargs,
    )


def _patches(registry, run_result=None):
    return (
        patch.object(cb, "get_signed_chain_registry", return_value=registry),
        patch.object(cb, "run_signed_tool", new=AsyncMock(return_value=run_result)),
        patch.object(cb, "set_session_tenant", new=AsyncMock()),
    )


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


async def test_plan_persists_template_steps():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei", "chisel"})
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory).plan("t1")
    assert len(rows) == 2
    assert {r.step["step_id"] for r in rows} == {"s1", "s2"}
    assert all(r.status == "planned" for r in rows)
    assert all(r.chain_id == "t1" and r.template_id == "t1" for r in rows)
    s2 = next(r for r in rows if r.step["step_id"] == "s2")
    assert s2.mitre_technique == "T1090"
    assert s2.step["tool"] == "chisel"
    assert s2.step["expected_evidence"] == "evidence-s2"
    assert len(factory.store) == 2


async def test_plan_idempotent_returns_existing_rows():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    p1, p2, p3 = _patches(registry)
    builder = _builder(factory)
    with p1, p2, p3:
        first = await builder.plan("t1")
        second = await builder.plan("t1")
    assert len(second) == 2
    assert {id(r) for r in first} == {id(r) for r in second}
    assert len(factory.store) == 2


async def test_plan_registry_unavailable_is_empty():
    factory = _FakeFactory()
    p1, p2, p3 = _patches(None)
    with p1, p2, p3:
        assert await _builder(factory).plan("t1") == []
        assert await _builder(factory).run("t1") is None
    assert factory.store == []


async def test_plan_missing_template_is_empty():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools=set())
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        assert await _builder(factory).plan("nope") == []


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


async def test_execute_done_and_tool_unavailable_skip():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    run = AsyncMock(return_value={"stdout": "ok", "stderr": "", "exit_code": 0, "duration_ms": 5})
    p1, p2, p3 = _patches(registry, run_result=None)
    with p1, p2, p3, patch.object(cb, "run_signed_tool", new=run):
        builder = _builder(factory)
        await builder.plan("t1")
        summary = await builder.execute("t1")
    assert summary.chain_id == "t1"
    assert summary.done == 1 and summary.skipped == 1 and summary.failed == 0
    by_id = {o.step_id: o for o in summary.outcomes}
    assert by_id["s1"].status == "done"
    assert by_id["s2"].status == "skipped" and by_id["s2"].detail == "tool_unavailable"
    # chisel has no catalog YAML → resolve miss must not reach the tool plane
    assert run.call_count == 1
    s1_row = next(r for r in factory.store if r.step["step_id"] == "s1")
    assert s1_row.status == "done"
    assert s1_row.step["output_excerpt"] == "ok"
    s2_row = next(r for r in factory.store if r.step["step_id"] == "s2")
    assert s2_row.step["skip_reason"] == "tool_unavailable"


async def test_execute_failed_status_records_error():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei", "chisel"})
    run = AsyncMock(return_value={"stdout": "", "stderr": "boom", "exit_code": 1, "duration_ms": 3})
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3, patch.object(cb, "run_signed_tool", new=run):
        builder = _builder(factory)
        await builder.plan("t1")
        summary = await builder.execute("t1")
    assert summary.failed == 2
    s1_row = next(r for r in factory.store if r.step["step_id"] == "s1")
    assert s1_row.status == "failed"
    assert "boom" in (s1_row.error or "")
    assert s1_row.step["error_excerpt"] == "boom"


async def test_execute_reruns_running_rows_resume():
    """A worker that died mid-step left a ``running`` row; execute re-drives it."""
    factory = _FakeFactory()
    factory.store.append(
        ChainStep(
            tenant_id=_TENANT,
            scan_id=_SCAN,
            chain_id="t1",
            template_id="t1",
            phase="recon",
            depth=0,
            step={
                "step_id": "r1",
                "phase": "recon",
                "depth": 0,
                "hypothesis": "h",
                "tool": "nuclei",
                "expected_evidence": "e",
            },
            status="running",
        )
    )
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    run = AsyncMock(
        return_value={"stdout": "resumed", "stderr": "", "exit_code": 0, "duration_ms": 1}
    )
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3, patch.object(cb, "run_signed_tool", new=run):
        summary = await _builder(factory).execute("t1")
    assert summary.done == 1
    assert factory.store[0].status == "done"
    assert factory.store[0].step["output_excerpt"] == "resumed"


async def test_execute_empty_chain_returns_zero_summary():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools=set())
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        summary = await _builder(factory).execute("t1")
    assert summary.planned == 0 and summary.done == 0


async def test_budget_signal_is_advisory_not_a_stop(caplog):
    factory = _FakeFactory()
    registry = _FakeRegistry([_template(budget=1)], available_tools={"nuclei", "chisel"})
    run = AsyncMock(return_value={"stdout": "ok", "stderr": "", "exit_code": 0, "duration_ms": 1})
    p1, p2, p3 = _patches(registry)
    with (
        caplog.at_level(logging.INFO, logger=cb.__name__),
        p1,
        p2,
        p3,
        patch.object(cb, "run_signed_tool", new=run),
    ):
        builder = _builder(factory)
        await builder.plan("t1")
        summary = await builder.execute("t1")
    assert summary.budget_signal is True
    # soft budget: both steps still ran (signal, never a hard stop — §9.1)
    assert run.call_count == 2
    assert any("chain_builder_budget_signal" in r.getMessage() for r in caplog.records)


async def test_run_end_to_end_plan_then_execute():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    run = AsyncMock(return_value={"stdout": "ok", "stderr": "", "exit_code": 0, "duration_ms": 2})
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3, patch.object(cb, "run_signed_tool", new=run):
        summary = await _builder(factory).run("t1")
    assert summary is not None
    assert summary.planned == 2 and summary.done == 1 and summary.skipped == 1


# ---------------------------------------------------------------------------
# LLM combine/modify hook (§9.2)
# ---------------------------------------------------------------------------

_VALID_LLM_PLAN = (
    '```json\n{"steps": [{"step_id": "x1", "phase": "recon", "depth": 0,'
    ' "hypothesis": "h", "tool": "httpx", "expected_evidence": "e",'
    ' "fallback": null, "mitre_technique": "T1595"}]}\n```'
)


async def test_llm_adjust_valid_json_replaces_template():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"httpx"})
    llm = AsyncMock(return_value=_VALID_LLM_PLAN)
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory, llm_caller=llm).plan("t1")
    assert len(rows) == 1
    assert rows[0].step["step_id"] == "x1"
    assert rows[0].step["tool"] == "httpx"
    assert rows[0].mitre_technique == "T1595"
    assert rows[0].template_id == "t1"  # provenance keeps the base template
    llm.assert_awaited_once()


async def test_llm_adjust_invalid_json_falls_back_to_template():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    llm = AsyncMock(return_value="not json at all")
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory, llm_caller=llm).plan("t1")
    assert {r.step["step_id"] for r in rows} == {"s1", "s2"}


async def test_llm_adjust_exception_falls_back_to_template():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    llm = AsyncMock(side_effect=RuntimeError("llm down"))
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory, llm_caller=llm).plan("t1")
    assert {r.step["step_id"] for r in rows} == {"s1", "s2"}


async def test_llm_adjust_duplicate_step_ids_rejected():
    dup = (
        '{"steps": ['
        '{"step_id": "x1", "phase": "recon", "depth": 0, "hypothesis": "h",'
        ' "tool": "httpx", "expected_evidence": "e"},'
        '{"step_id": "x1", "phase": "recon", "depth": 1, "hypothesis": "h",'
        ' "tool": "nuclei", "expected_evidence": "e"}]}'
    )
    assert cb._parse_llm_plan(dup) is None


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("http://target.local:8080", cb.TargetKind.URL),
        ("https://example.com", cb.TargetKind.URL),
        ("target.local", cb.TargetKind.DOMAIN),
        ("10.0.0.5", cb.TargetKind.IP),
        ("10.0.0.0/8", cb.TargetKind.CIDR),
        ("", cb.TargetKind.URL),
    ],
)
def test_infer_target_kind(target, expected):
    assert cb._infer_target_kind(target) is expected


def test_parse_llm_plan_strictness():
    assert cb._parse_llm_plan("") is None
    assert cb._parse_llm_plan("no braces") is None
    assert cb._parse_llm_plan('{"steps": []}') is None
    missing_key = '{"steps": [{"step_id": "x", "phase": "recon", "depth": 0, "hypothesis": "h"}]}'
    assert cb._parse_llm_plan(missing_key) is None
    bad_depth = (
        '{"steps": [{"step_id": "x", "phase": "recon", "depth": -1,'
        ' "hypothesis": "h", "tool": "t", "expected_evidence": "e"}]}'
    )
    assert cb._parse_llm_plan(bad_depth) is None
    bad_mitre = (
        '{"steps": [{"step_id": "x", "phase": "recon", "depth": 0,'
        ' "hypothesis": "h", "tool": "t", "expected_evidence": "e",'
        ' "mitre_technique": "X9999"}]}'
    )
    parsed = cb._parse_llm_plan(bad_mitre)
    assert parsed is not None and parsed[0]["mitre_technique"] is None


# ---------------------------------------------------------------------------
# §12.6 steer directives + §12.3 chain-memory compaction
# ---------------------------------------------------------------------------


class _FakeSteer:
    """Stand-in for a persisted ``scan_events`` steer row."""

    event = "steer"

    def __init__(self, text: str, created_at: datetime) -> None:
        self.id = f"steer-{created_at.isoformat()}"
        self.message = text
        self.data = {"kind": "direction"}
        self.created_at = created_at


def _steer_rows(factory: _FakeFactory, *texts: str) -> list[_FakeSteer]:
    base = datetime(2026, 1, 1, tzinfo=UTC)
    out = []
    for i, text in enumerate(texts):
        ev = _FakeSteer(text, base.replace(minute=i))
        factory.store.append(ev)
        out.append(ev)
    return out


def _chain_row(
    step_id: str, tool: str = "nuclei", excerpt: str = "", status: str = "planned"
) -> ChainStep:
    return ChainStep(
        tenant_id=_TENANT,
        scan_id=_SCAN,
        chain_id="t1",
        parent_id=None,
        template_id="t1",
        phase="recon",
        depth=0,
        step={
            "step_id": step_id,
            "phase": "recon",
            "depth": 0,
            "hypothesis": "h" * 50,
            "tool": tool,
            "expected_evidence": "e",
            "output_excerpt": excerpt,
        },
        mitre_technique=None,
        status=status,
    )


async def test_plan_appends_steers_without_llm():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    _steer_rows(factory, "run nuclei against /admin", "check for open redirect")
    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory).plan("t1")
    assert len(rows) == 4  # 2 template steps + 2 steer rows
    steer_rows = [r for r in rows if r.step.get("steer")]
    assert [r.step["step_id"] for r in steer_rows] == ["steer-1", "steer-2"]
    assert steer_rows[0].step["tool"] == "nuclei"  # catalog match found in text
    assert steer_rows[1].step["tool"] == ""  # no catalog tool named → tool_unavailable later
    assert all(r.phase == "custom" for r in steer_rows)
    assert steer_rows[0].step["hypothesis"].startswith("Operator steer:")


async def test_plan_steers_inject_into_llm_prompt():
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    _steer_rows(factory, "focus on the admin panel")
    captured: dict = {}

    async def llm(system_prompt: str, user_prompt: str, scan_id: str, phase: str) -> str:
        captured["user_prompt"] = user_prompt
        return json.dumps(
            {
                "steps": [
                    {
                        "step_id": "x1",
                        "phase": "recon",
                        "depth": 0,
                        "hypothesis": "h",
                        "tool": "nuclei",
                        "expected_evidence": "e",
                    }
                ]
            }
        )

    p1, p2, p3 = _patches(registry)
    with p1, p2, p3:
        rows = await _builder(factory, llm_caller=llm).plan("t1")
    assert "Operator steer directives" in captured["user_prompt"]
    assert "focus on the admin panel" in captured["user_prompt"]
    assert len(rows) == 1  # LLM plan wins; steer rows are not appended on top


async def test_execute_midflight_steers_annotate_pending_rows(caplog):
    factory = _FakeFactory()
    registry = _FakeRegistry([_template()], available_tools={"nuclei"})
    factory.store.append(_chain_row("s1"))
    factory.store.append(_chain_row("s2"))
    _steer_rows(factory, "prioritize auth bypass")
    run_result = {"exit_code": 0, "stdout": "ok", "duration_ms": 10}
    p1, p2, p3 = _patches(registry, run_result)
    with caplog.at_level(logging.INFO), p1, p2, p3:
        summary = await _builder(factory).execute("t1")
    assert summary.done == 2
    events = {getattr(rec, "event", None) for rec in caplog.records}
    assert "chain_steered_midflight" in events
    by_id = {r.step.get("step_id"): r for r in factory.store if isinstance(r, ChainStep)}
    assert by_id["s2"].step.get("steer_directives") == ["prioritize auth bypass"]
    assert "steer_directives" not in by_id["s1"].step  # already executed when steer arrived


async def test_build_chain_memory_compacts_big_history():
    factory = _FakeFactory()
    rows = [_chain_row(f"s{i}", excerpt="x" * 1000, status="done") for i in range(60)]
    builder = _builder(factory)
    summary_text = "SUMMARY of 60 steps"
    with patch(
        "src.agents.memory_compressor.call_llm_for_task",
        new=AsyncMock(return_value=SimpleNamespace(text=summary_text)),
    ):
        memory = await builder._build_chain_memory(rows)
    assert memory is not None
    assert summary_text in memory
    assert "COMPRESSED CONTEXT" in memory
    assert len(memory) // 4 <= 32_768  # §12.3 token budget


async def test_build_chain_memory_small_history_no_compaction():
    builder = _builder(_FakeFactory())
    rows = [_chain_row("s1", excerpt="small", status="done")]
    memory = await builder._build_chain_memory(rows)
    assert memory is None
