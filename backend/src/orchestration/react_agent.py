"""ReAct-loop agent — iterative thought→action→observation cycle.

Replaces single-shot LLM calls with multi-step reasoning loops
(5-10 iterations) where the agent thinks, acts via tools, and
observes results before producing a final answer.

Inspired by the ReAct paper (Yao et al. 2022) and Shannon's
iterative exploitation approach (Ось D п.1 из Развитие2.md).
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_MAX_ITERATIONS = 10
DEFAULT_MAX_MALFORMED_REPAIRS = 2

# P3.4 (LLM productivity): observation cap for the ReAct prompt transcript.
# Head+tail smart truncation keeps both the verdict summary and the tail
# result tables (nmap/sqlmap emit the interesting rows at the end).
_OBSERVATION_LIMIT = 2000

# P3.4: repeated-action detection window — the last N action keys. An action
# re-occurring within the window stops the loop (catches A->B->A oscillation);
# a legitimate revisit after more than N other actions stays allowed.
_RECENT_ACTION_WINDOW = 4

# §6.4: prompts sent after a malformed/empty LLM response carry explicit repair
# feedback, so each retry differs from the previous prompt (old behaviour: the
# identical prompt was re-sent until the repair cap tripped).
_EMPTY_RESPONSE_FEEDBACK = (
    "Your previous response was EMPTY. Reply with exactly one block:\n"
    "Thought: ...\n"
    'Action: tool_name({"arg": "value"})\n'
    "or:\n"
    "Final Answer: <conclusion> confidence 0.0-1.0"
)
_MALFORMED_FEEDBACK = (
    "Your previous response did not match the required ReAct format. Use exactly:\n"
    "Thought: <reasoning>\n"
    'Action: tool_name({"arg": "value"})\n'
    "or:\n"
    "Final Answer: <conclusion> confidence 0.0-1.0"
)


class ReActStepType(StrEnum):
    THOUGHT = "thought"
    ACTION = "action"
    OBSERVATION = "observation"


class ReActStopReason(StrEnum):
    """Why the ReAct loop stopped — makes non-answers explicit and auditable."""

    FINAL_ANSWER = "final_answer"
    MAX_ITERATIONS = "max_iterations"
    MALFORMED_OUTPUT = "malformed_output"
    REPEATED_ACTION = "repeated_action"
    NO_EXECUTOR = "no_executor"
    NO_LLM = "no_llm"
    LLM_ERROR = "llm_error"


@dataclass
class ReActStep:
    """A single step in a ReAct reasoning loop."""

    step_type: ReActStepType
    content: str
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None
    tool_result: Any = None
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class ReActResult:
    """Final result from a ReAct loop."""

    answer: str
    iterations: int
    steps: list[ReActStep] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    confidence: float = 0.0
    total_duration_seconds: float = 0.0
    stop_reason: str = ReActStopReason.MAX_ITERATIONS.value
    # True only when at least one real tool observation was produced. Model
    # confidence alone MUST NOT be treated as proof — the caller uses this to
    # decide whether a finding may be confirmed.
    evidence_backed: bool = False
    error: str = ""
    # §5.5 signal (never a loop stop): True when the confidence reported on the
    # Final Answer met ``ReActAgent.confidence_threshold``. Observability only —
    # the iteration budget is ``max_iterations``.
    confidence_threshold_met: bool = False


def _parse_action(response_text: str) -> tuple[str | None, str | None]:
    """Extract ``Action: tool({...})`` with balanced-paren, string-aware scanning.

    §6.4: the old non-greedy ``\\((.*?)\\)`` regex broke on nested parentheses
    inside JSON argument values (e.g. ``{"url": "http://x?q=(1)"}``) and
    silently dropped the args to ``{}``. Returns ``(tool_name, args_str)`` or
    ``(None, None)`` when no balanced action block is present.
    """
    m = re.search(r"Action:\s*(\w+)\s*\(", response_text, re.IGNORECASE)
    if not m:
        return None, None
    open_idx = m.end() - 1
    depth = 0
    in_str = False
    esc = False
    for i in range(open_idx, len(response_text)):
        ch = response_text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return m.group(1), response_text[open_idx + 1 : i]
    return None, None


def _truncate_observation(text: str, limit: int = _OBSERVATION_LIMIT) -> str:
    """Head+tail truncation so long tool output keeps BOTH ends.

    A pure head cut (the old ``str(result)[:2000]``) drops the verdict tables
    nmap/sqlmap emit at the tail. Total length stays ``<= limit``.
    """
    if len(text) <= limit:
        return text
    marker_budget = 64
    head = int(limit * 0.75)
    tail = max(0, limit - head - marker_budget)
    if tail == 0:
        return text[:head]
    marker = f"...[truncated {len(text) - head - tail} chars]..."
    return f"{text[:head]}\n{marker}\n{text[-tail:]}"


class ReActAgent:
    """Iterative reasoning agent using thought→action→observation cycles.

    Instead of a single LLM call, the agent:
    1. THINKS about what to do next
    2. ACTS by invoking a tool
    3. OBSERVES the tool output
    4. Repeats until confident or max iterations reached

    This mirrors Shannon's iterative exploitation where the agent
    adapts its strategy based on real tool feedback.
    """

    def __init__(
        self,
        task_description: str,
        available_tools: dict[str, Any] | None = None,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
        confidence_threshold: float = 0.85,
    ) -> None:
        self.task_description = task_description
        self.available_tools = available_tools or {}
        self.max_iterations = max_iterations
        self.confidence_threshold = confidence_threshold
        self._steps: list[ReActStep] = []
        self._tools_used: list[str] = []

    @property
    def steps(self) -> list[ReActStep]:
        return list(self._steps)

    @property
    def tools_used(self) -> list[str]:
        return list(self._tools_used)

    def add_thought(self, content: str) -> ReActStep:
        step = ReActStep(step_type=ReActStepType.THOUGHT, content=content)
        self._steps.append(step)
        logger.debug("ReAct THOUGHT: %s", content[:100])
        return step

    def add_action(
        self,
        tool_name: str,
        tool_args: dict[str, Any] | None = None,
        content: str = "",
    ) -> ReActStep:
        step = ReActStep(
            step_type=ReActStepType.ACTION,
            content=content or f"Calling {tool_name}",
            tool_name=tool_name,
            tool_args=tool_args,
        )
        self._steps.append(step)
        if tool_name not in self._tools_used:
            self._tools_used.append(tool_name)
        logger.debug("ReAct ACTION: %s(%s)", tool_name, json.dumps(tool_args or {})[:100])
        return step

    def add_observation(self, content: str, tool_result: Any = None) -> ReActStep:
        step = ReActStep(
            step_type=ReActStepType.OBSERVATION,
            content=content,
            tool_result=tool_result,
        )
        self._steps.append(step)
        logger.debug("ReAct OBSERVATION: %s", content[:100])
        return step

    async def run(
        self,
        system_prompt: str = "",
        llm_caller: Any = None,
        tool_executor: Any = None,
        scan_id: str | None = None,
        *,
        require_tools: bool = False,
        max_malformed_repairs: int = DEFAULT_MAX_MALFORMED_REPAIRS,
    ) -> ReActResult:
        """Run the ReAct loop, then best-effort persist the full trace (R-9.4)."""
        result = await self._run_impl(
            system_prompt,
            llm_caller,
            tool_executor,
            scan_id,
            require_tools=require_tools,
            max_malformed_repairs=max_malformed_repairs,
        )
        try:
            from src.llm.react_trace_store import persist_react_trace

            await persist_react_trace(result=result, scan_id=scan_id)
        except Exception:
            logger.debug("react_trace persist wrapper suppressed error", exc_info=True)
        return result

    async def _run_impl(
        self,
        system_prompt: str = "",
        llm_caller: Any = None,
        tool_executor: Any = None,
        scan_id: str | None = None,
        *,
        require_tools: bool = False,
        max_malformed_repairs: int = DEFAULT_MAX_MALFORMED_REPAIRS,
    ) -> ReActResult:
        """Execute the ReAct loop with bounded, auditable stopping conditions.

        ``require_tools=True`` marks tool-execution mode: a missing
        ``tool_executor`` is a configuration error (the loop stops immediately
        with ``NO_EXECUTOR`` rather than pretending to act). With
        ``require_tools=False`` the loop is analysis-only and never claims to
        have executed actions.

        Guarantees:
        * malformed LLM output is repaired at most ``max_malformed_repairs``
          times, then the loop stops (no infinite JSON-repair loops);
        * repeating the same action without a new observation stops the loop;
        * ``evidence_backed`` is True only if a real tool observation occurred —
          model confidence alone never confirms a finding.
        """
        start = time.monotonic()
        confidence = 0.0
        answer = ""
        stop_reason = ReActStopReason.MAX_ITERATIONS
        error = ""
        evidence_backed = False
        malformed_count = 0
        recent_action_keys: deque[str] = deque(maxlen=_RECENT_ACTION_WINDOW)
        confidence_met = False
        repair_feedback = ""

        if require_tools and tool_executor is None:
            duration = time.monotonic() - start
            return self.finalize(
                answer="",
                confidence=0.0,
                duration=duration,
                stop_reason=ReActStopReason.NO_EXECUTOR,
                evidence_backed=False,
                error="tool_executor is required for tool-execution mode",
            )

        if llm_caller is None:
            duration = time.monotonic() - start
            return self.finalize(
                answer="",
                confidence=0.0,
                duration=duration,
                stop_reason=ReActStopReason.NO_LLM,
                evidence_backed=False,
                error="no llm_caller provided",
            )

        for _iteration in range(self.max_iterations):
            prompt = format_react_prompt(
                system_prompt or "You are a security analysis agent.",
                self.task_description,
                agent=self,
                max_iterations=self.max_iterations,
                repair_feedback=repair_feedback,
            )

            try:
                response_text = await llm_caller(
                    system_prompt, prompt, scan_id=scan_id, phase="react_loop"
                )
            except Exception as exc:
                self.add_observation(f"LLM call failed: {exc}")
                stop_reason = ReActStopReason.LLM_ERROR
                error = str(exc)
                break

            if not response_text:
                malformed_count += 1
                if malformed_count > max_malformed_repairs:
                    stop_reason = ReActStopReason.MALFORMED_OUTPUT
                    error = "empty LLM response after repair attempts"
                    break
                repair_feedback = _EMPTY_RESPONSE_FEEDBACK
                continue

            thought_m = re.search(r"Thought:\s*(.+?)(?:\n|$)", response_text, re.IGNORECASE)
            # §6.4: multi-line Final Answer — capture until the next block
            # marker or end-of-string (old regex truncated at the first "\n").
            final_m = re.search(
                r"Final Answer:\s*(.*?)\s*(?=\n[ \t]*(?:Thought|Action|Observation)\s*:|\Z)",
                response_text,
                re.IGNORECASE | re.DOTALL,
            )
            action_name, action_args_str = _parse_action(response_text)

            if final_m and final_m.group(1).strip():
                answer = final_m.group(1).strip()
                # P3.4: confidence is parsed ONLY from the Final Answer block —
                # a number mentioned mid-loop in a Thought must not become the
                # final confidence.
                conf_m = re.search(r"confidence[:\s]+([0-9.]+)", answer, re.IGNORECASE)
                if conf_m:
                    try:
                        confidence = float(conf_m.group(1))
                    except ValueError:
                        confidence = 0.8
                else:
                    confidence = 0.8
                # §5.5: the confidence threshold is a recorded SIGNAL, never a
                # loop stop — the budget is max_iterations (and the model's own
                # Final Answer). Callers read ``confidence_threshold_met``.
                confidence_met = confidence >= self.confidence_threshold
                logger.info(
                    "react_confidence_threshold_signal",
                    extra={
                        "threshold": self.confidence_threshold,
                        "confidence": confidence,
                        "met": confidence_met,
                        "scan_id": scan_id,
                    },
                )
                stop_reason = ReActStopReason.FINAL_ANSWER
                break

            # Neither a final answer nor a parseable step -> malformed.
            if not thought_m and action_name is None:
                malformed_count += 1
                if malformed_count > max_malformed_repairs:
                    stop_reason = ReActStopReason.MALFORMED_OUTPUT
                    error = "unparseable LLM output after repair attempts"
                    break
                repair_feedback = _MALFORMED_FEEDBACK
                continue

            repair_feedback = ""

            if thought_m:
                self.add_thought(thought_m.group(1).strip())

            if action_name is not None:
                tool_name = action_name
                try:
                    tool_args = json.loads(action_args_str) if action_args_str.strip() else {}
                except Exception:
                    tool_args = {}

                action_key = f"{tool_name}:{json.dumps(tool_args, sort_keys=True, default=str)}"
                if action_key in recent_action_keys:
                    stop_reason = ReActStopReason.REPEATED_ACTION
                    error = f"repeated action without new data: {tool_name}"
                    break
                recent_action_keys.append(action_key)

                self.add_action(tool_name, tool_args)

                if tool_executor is None:
                    # Analysis-only mode: we cannot execute, and must not fake an
                    # observation. Record honestly and stop.
                    self.add_observation("(analysis-only: no tool executor)")
                    stop_reason = ReActStopReason.NO_EXECUTOR
                    error = "action requested in analysis-only mode"
                    break

                try:
                    result = await tool_executor(tool_name, tool_args)
                    self.add_observation(_truncate_observation(str(result)), tool_result=result)
                    evidence_backed = True
                except Exception as exc:
                    self.add_observation(f"Tool error: {exc}")

        duration = time.monotonic() - start
        if not answer:
            answer = self.build_context_for_prompt()[:2000]
        return self.finalize(
            answer=answer,
            confidence=confidence,
            duration=duration,
            stop_reason=stop_reason,
            evidence_backed=evidence_backed,
            error=error,
            confidence_threshold_met=confidence_met,
        )

    def build_context_for_prompt(self) -> str:
        """Build conversation context from ReAct steps for inclusion in LLM prompt."""
        lines: list[str] = []
        for step in self._steps:
            if step.step_type == ReActStepType.THOUGHT:
                lines.append(f"Thought: {step.content}")
            elif step.step_type == ReActStepType.ACTION:
                args_str = json.dumps(step.tool_args, default=str) if step.tool_args else ""
                lines.append(f"Action: {step.tool_name}({args_str})")
            elif step.step_type == ReActStepType.OBSERVATION:
                lines.append(f"Observation: {step.content}")
        return "\n".join(lines)

    def finalize(
        self,
        answer: str,
        confidence: float,
        duration: float = 0.0,
        stop_reason: ReActStopReason | str = ReActStopReason.MAX_ITERATIONS,
        evidence_backed: bool = False,
        error: str = "",
        confidence_threshold_met: bool = False,
    ) -> ReActResult:
        return ReActResult(
            answer=answer,
            iterations=(len(self._steps) + 2) // 3,
            steps=self._steps,
            tools_used=self._tools_used,
            confidence=confidence,
            total_duration_seconds=duration,
            stop_reason=str(stop_reason),
            evidence_backed=evidence_backed,
            error=error,
            confidence_threshold_met=confidence_threshold_met,
        )


def format_react_prompt(
    system_prompt: str,
    task: str,
    agent: ReActAgent | None = None,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    repair_feedback: str = "",
) -> str:
    """Build a ReAct-formatted prompt for the LLM.

    Inserts ReAct structure into the prompt so the LLM follows
    thought→action→observation format.
    """
    context = ""
    if agent and agent.steps:
        context = "\n\nPrevious steps:\n" + agent.build_context_for_prompt()

    feedback = f"\n\n{repair_feedback}" if repair_feedback else ""

    # P3.3: render the executable tool allow-list so the model stops
    # hallucinating tools it cannot invoke. Empty (analysis-only mode) keeps
    # the historical prompt byte-identical.
    tools_block = ""
    if agent is not None and agent.available_tools:
        tool_lines: list[str] = []
        for name, spec in agent.available_tools.items():
            description = ""
            if isinstance(spec, str):
                description = spec
            elif isinstance(spec, dict):
                description = str(spec.get("description") or "")
            tool_lines.append(f"- {name}: {description}" if description else f"- {name}")
        tools_block = (
            "\n\nAvailable tools (invoke as Action: tool_name({...})); "
            "do not invent tools outside this list:\n" + "\n".join(tool_lines)
        )

    return (
        f"{system_prompt}\n\n"
        f"Task: {task}\n\n"
        f"You must reason step-by-step using the ReAct pattern:\n"
        f"1. Thought: Analyze the current state and decide what to do\n"
        f"2. Action: Choose a tool and provide arguments\n"
        f"3. Observation: Process the tool result\n"
        f"4. Repeat until confident (max {max_iterations} iterations)\n\n"
        f"Format each step as:\n"
        f"Thought: [your reasoning]\n"
        f"Action: [tool_name(args)]\n"
        f"Observation: [tool output summary]\n\n"
        f"When you have enough evidence, output:\n"
        f"Final Answer: [your conclusion with confidence 0.0-1.0]\n"
        f"{tools_block}"
        f"{context}"
        f"{feedback}"
    )


__all__ = [
    "DEFAULT_MAX_ITERATIONS",
    "ReActAgent",
    "ReActResult",
    "ReActStep",
    "ReActStepType",
    "ReActStopReason",
    "format_react_prompt",
]
