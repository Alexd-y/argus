"""Discovery, signature verification, and indexing of the ARGUS chain catalog.

At application startup :meth:`ChainTemplateRegistry.load` walks
``backend/config/chains/*.yaml`` (§9.2, plan 2026-12-22), verifies each
template's signature against ``backend/config/chains/SIGNATURES`` (Ed25519,
see :mod:`src.sandbox.signing`), schema-validates the step contract, and
indexes the templates by ``chain_id``.

The contract is **fail-closed**: any signature mismatch, schema violation,
duplicate ``chain_id``, or duplicate ``step_id`` aborts the load with
:class:`ChainTemplateRegistryLoadError`. Callers (:func:`get_signed_chain_registry`)
degrade to ``None`` — templates are a knowledge base, never a hard gate —
but a loaded registry is always fully validated.

Unlike the tool catalog, chain templates reference tools that may not exist
in the signed tool registry yet (chisel, sliver, …). :meth:`resolve_tool`
returns ``None`` for those so the chain-builder can mark the step
``tool_unavailable`` (skip with reason) instead of failing the chain.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import yaml

from src.sandbox.adapter_base import ToolDescriptor
from src.sandbox.signing import (
    IntegrityError,
    KeyManager,
    KeyNotFoundError,
    SignatureError,
    SignaturesFile,
)

_logger = logging.getLogger(__name__)

_SIGNATURES_FILENAME: Final[str] = "SIGNATURES"
_KEYS_DIRNAME: Final[str] = "_keys"
_SCHEMA_VERSION: Final[int] = 1
_MITRE_RE: Final[re.Pattern[str]] = re.compile(r"^T\d{4}$")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ChainTemplateRegistryLoadError(Exception):
    """Raised by :meth:`ChainTemplateRegistry.load` for any fail-closed condition."""


# ---------------------------------------------------------------------------
# Data model (§9.1 step contract + §9.2 template schema)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainTemplateStep:
    """One planned step of a chain template (§9.1 contract)."""

    step_id: str
    phase: str
    depth: int
    hypothesis: str
    tool: str
    expected_evidence: str
    fallback: str | None = None
    mitre_technique: str | None = None


@dataclass(frozen=True)
class ChainTemplate:
    """A signed chain template: knowledge base + start for the LLM.

    Templates never constrain the emergent chain — the builder combines and
    modifies them per target (§9.2).
    """

    chain_id: str
    version: int
    title: str
    description: str
    phases: tuple[str, ...]
    budget_max_steps: int
    budget_soft: bool
    steps: tuple[ChainTemplateStep, ...]


@dataclass(frozen=True)
class ChainTemplateSummary:
    """Summary of a successful registry load (consumed by readiness probes)."""

    total: int
    chain_ids: tuple[str, ...]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class ChainTemplateRegistry:
    """In-memory index of signed chain templates.

    Construct once per process; :meth:`load` is idempotent (re-loads on
    rotation). Lookups are O(1). The registry never spawns subprocesses or
    touches the network — it is pure parse + verify + index.
    """

    def __init__(
        self,
        chains_dir: Path,
        *,
        keys_dir: Path | None = None,
        signatures_path: Path | None = None,
    ) -> None:
        self._chains_dir = chains_dir
        self._keys_dir = keys_dir or chains_dir / _KEYS_DIRNAME
        self._signatures_path = signatures_path or chains_dir / _SIGNATURES_FILENAME
        self._templates: dict[str, ChainTemplate] = {}
        self._key_manager = KeyManager(self._keys_dir)

    # -- public API ----------------------------------------------------------

    @property
    def chains_dir(self) -> Path:
        return self._chains_dir

    @property
    def keys_dir(self) -> Path:
        return self._keys_dir

    @property
    def signatures_path(self) -> Path:
        return self._signatures_path

    def load(self) -> ChainTemplateSummary:
        """Discover, verify, and index every YAML template under :attr:`chains_dir`.

        Fail-closed: aborts with :class:`ChainTemplateRegistryLoadError` if any
        template fails its schema or its signature, or introduces a duplicate
        ``chain_id`` / ``step_id``.

        Returns a :class:`ChainTemplateSummary` on success.
        """
        if not self._chains_dir.exists():
            raise ChainTemplateRegistryLoadError(
                f"chains directory {self._chains_dir!s} does not exist"
            )
        if not self._chains_dir.is_dir():
            raise ChainTemplateRegistryLoadError(
                f"chains path {self._chains_dir!s} is not a directory"
            )

        try:
            self._key_manager.load()
        except SignatureError as exc:
            raise ChainTemplateRegistryLoadError(f"failed to load signing keys: {exc}") from exc

        signatures = self._load_signatures()
        yaml_paths = sorted(p for p in self._chains_dir.glob("*.yaml") if p.is_file())

        loaded: dict[str, ChainTemplate] = {}
        for yaml_path in yaml_paths:
            template = self._load_and_verify(yaml_path, signatures)
            if template.chain_id in loaded:
                raise ChainTemplateRegistryLoadError(
                    f"duplicate chain_id {template.chain_id!r} "
                    "(already loaded from another YAML)"
                )
            loaded[template.chain_id] = template

        self._templates = loaded
        summary = ChainTemplateSummary(
            total=len(loaded),
            chain_ids=tuple(sorted(loaded)),
        )
        _logger.info(
            "chain_template_registry.loaded",
            extra={"event": "chain_template_registry.loaded", "total": summary.total},
        )
        return summary

    def get(self, chain_id: str) -> ChainTemplate | None:
        """Return the template for ``chain_id`` or ``None`` if absent."""
        return self._templates.get(chain_id)

    def all_templates(self) -> list[ChainTemplate]:
        """Return every loaded template (sorted by ``chain_id``)."""
        return [self._templates[cid] for cid in sorted(self._templates)]

    def resolve_tool(self, tool_id: str) -> ToolDescriptor | None:
        """Resolve a template ``tool`` reference against the signed tool registry.

        Returns ``None`` when the tool has no catalog YAML yet (chisel, sliver,
        msfconsole-adapter-only, …): the chain-builder marks such steps
        ``tool_unavailable`` (skip with reason) instead of failing the chain.
        """
        from src.orchestration.signed_tool_runner import get_signed_tool_registry  # noqa: PLC0415

        registry = get_signed_tool_registry()
        if registry is None:
            return None
        return registry.resolve(tool_id)

    def __len__(self) -> int:
        return len(self._templates)

    def __contains__(self, chain_id: object) -> bool:
        return isinstance(chain_id, str) and chain_id in self._templates

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(sorted(self._templates))

    # -- private helpers -----------------------------------------------------

    def _load_signatures(self) -> SignaturesFile:
        if not self._signatures_path.exists():
            raise ChainTemplateRegistryLoadError(
                f"SIGNATURES file {self._signatures_path!s} does not exist"
            )
        try:
            return SignaturesFile.from_file(self._signatures_path)
        except SignatureError as exc:
            raise ChainTemplateRegistryLoadError(f"failed to parse SIGNATURES: {exc}") from exc

    def _load_and_verify(self, yaml_path: Path, signatures: SignaturesFile) -> ChainTemplate:
        try:
            yaml_bytes = yaml_path.read_bytes()
        except OSError as exc:
            raise ChainTemplateRegistryLoadError(
                f"failed to read chain template {yaml_path!s}: {exc}"
            ) from exc

        relative_path = yaml_path.relative_to(self._chains_dir).as_posix()
        try:
            signatures.verify_one(
                relative_path=relative_path,
                yaml_bytes=yaml_bytes,
                public_key_resolver=self._key_manager.get,
            )
        except (IntegrityError, KeyNotFoundError) as exc:
            raise ChainTemplateRegistryLoadError(
                f"signature verification failed for {relative_path!r}: {exc}"
            ) from exc

        try:
            payload = yaml.safe_load(yaml_bytes)
        except yaml.YAMLError as exc:
            raise ChainTemplateRegistryLoadError(
                f"YAML parse error in {relative_path!r}: {exc}"
            ) from exc

        return _parse_template(payload, relative_path)


# ---------------------------------------------------------------------------
# Schema validation (§9.2 template schema, fail-closed)
# ---------------------------------------------------------------------------


def _require(cond: bool, rel: str, msg: str) -> None:
    if not cond:
        raise ChainTemplateRegistryLoadError(f"{rel}: {msg}")


def _parse_step(raw: object, rel: str, index: int) -> ChainTemplateStep:
    where = f"{rel} steps[{index}]"
    _require(isinstance(raw, dict), where, "step must be a mapping")
    assert isinstance(raw, dict)
    for key in ("step_id", "phase", "hypothesis", "tool", "expected_evidence"):
        _require(key in raw, where, f"missing required key {key!r}")
    step_id = raw["step_id"]
    phase = raw["phase"]
    hypothesis = raw["hypothesis"]
    tool = raw["tool"]
    expected_evidence = raw["expected_evidence"]
    _require(
        isinstance(step_id, str) and step_id.strip(), where, "step_id must be a non-empty string"
    )
    _require(isinstance(phase, str) and phase.strip(), where, "phase must be a non-empty string")
    _require(
        isinstance(hypothesis, str) and hypothesis.strip(),
        where,
        "hypothesis must be a non-empty string",
    )
    _require(isinstance(tool, str) and tool.strip(), where, "tool must be a non-empty string")
    _require(
        isinstance(expected_evidence, str) and expected_evidence.strip(),
        where,
        "expected_evidence must be a non-empty string",
    )
    depth = raw.get("depth", 0)
    _require(
        isinstance(depth, int) and not isinstance(depth, bool) and depth >= 0,
        where,
        "depth must be an int >= 0",
    )
    fallback = raw.get("fallback")
    _require(
        fallback is None or (isinstance(fallback, str) and fallback.strip()),
        where,
        "fallback must be a string or null",
    )
    mitre = raw.get("mitre_technique")
    _require(
        mitre is None or (isinstance(mitre, str) and _MITRE_RE.match(mitre)),
        where,
        "mitre_technique must match ^T\\d{4}$ or be null",
    )
    return ChainTemplateStep(
        step_id=step_id.strip(),
        phase=phase.strip(),
        depth=depth,
        hypothesis=hypothesis.strip(),
        tool=tool.strip(),
        expected_evidence=expected_evidence.strip(),
        fallback=fallback.strip() if isinstance(fallback, str) else None,
        mitre_technique=mitre if isinstance(mitre, str) else None,
    )


def _parse_template(payload: object, rel: str) -> ChainTemplate:
    _require(isinstance(payload, dict), rel, "template must be a mapping")
    assert isinstance(payload, dict)
    for key in ("schema_version", "chain_id", "version", "title", "description", "phases", "steps"):
        _require(key in payload, rel, f"missing required key {key!r}")

    schema_version = payload["schema_version"]
    _require(schema_version == _SCHEMA_VERSION, rel, f"schema_version must be {_SCHEMA_VERSION}")
    chain_id = payload["chain_id"]
    version = payload["version"]
    title = payload["title"]
    description = payload["description"]
    phases = payload["phases"]
    steps_raw = payload["steps"]
    _require(
        isinstance(chain_id, str) and chain_id.strip(), rel, "chain_id must be a non-empty string"
    )
    _require(
        isinstance(version, int) and not isinstance(version, bool) and version >= 1,
        rel,
        "version must be an int >= 1",
    )
    _require(isinstance(title, str) and title.strip(), rel, "title must be a non-empty string")
    _require(
        isinstance(description, str) and description.strip(),
        rel,
        "description must be a non-empty string",
    )
    _require(isinstance(phases, list) and phases, rel, "phases must be a non-empty list")
    _require(
        all(isinstance(p, str) and p.strip() for p in phases),
        rel,
        "phases entries must be non-empty strings",
    )
    _require(isinstance(steps_raw, list) and steps_raw, rel, "steps must be a non-empty list")

    budget_raw = payload.get("budget", {})
    _require(isinstance(budget_raw, dict), rel, "budget must be a mapping")
    assert isinstance(budget_raw, dict)
    max_steps = budget_raw.get("max_steps", 16)
    soft = budget_raw.get("soft", True)
    _require(
        isinstance(max_steps, int) and not isinstance(max_steps, bool) and max_steps >= 1,
        rel,
        "budget.max_steps must be an int >= 1",
    )
    _require(isinstance(soft, bool), rel, "budget.soft must be a bool")

    steps: list[ChainTemplateStep] = []
    seen_step_ids: set[str] = set()
    for index, raw_step in enumerate(steps_raw):
        step = _parse_step(raw_step, rel, index)
        _require(step.step_id not in seen_step_ids, rel, f"duplicate step_id {step.step_id!r}")
        seen_step_ids.add(step.step_id)
        steps.append(step)

    return ChainTemplate(
        chain_id=chain_id.strip(),
        version=version,
        title=title.strip(),
        description=description.strip(),
        phases=tuple(str(p).strip() for p in phases),
        budget_max_steps=max_steps,
        budget_soft=bool(soft),
        steps=tuple(steps),
    )


# ---------------------------------------------------------------------------
# Process-wide singleton (mirrors signed_tool_runner)
# ---------------------------------------------------------------------------


def _chains_catalog_dir() -> Path:
    """Return the signed chain catalog directory (``backend/config/chains``)."""
    return Path(__file__).resolve().parents[2] / "config" / "chains"


_CHAIN_REGISTRY: ChainTemplateRegistry | None = None
_CHAIN_REGISTRY_LOADED: bool = False


def get_signed_chain_registry() -> ChainTemplateRegistry | None:
    """Return the process-wide loaded :class:`ChainTemplateRegistry`, or ``None``.

    Cached process-wide (including the ``None`` fallback). Fail-open: a load
    failure is logged and returns ``None`` so callers degrade gracefully
    (chains are additive knowledge, never a hard gate on the 8-phase pipeline).
    """
    global _CHAIN_REGISTRY, _CHAIN_REGISTRY_LOADED
    if _CHAIN_REGISTRY_LOADED:
        return _CHAIN_REGISTRY
    _CHAIN_REGISTRY_LOADED = True
    try:
        registry = ChainTemplateRegistry(chains_dir=_chains_catalog_dir())
        registry.load()
        _CHAIN_REGISTRY = registry
    except Exception as exc:  # noqa: BLE001 — additive registry, fail-open
        _logger.warning(
            "chain_template_registry_load_failed",
            extra={"event": "chain_template_registry_load_failed", "error": str(exc)},
        )
        _CHAIN_REGISTRY = None
    return _CHAIN_REGISTRY


def reset_signed_chain_registry() -> None:
    """Test hook: drop the cached registry so the next call reloads it."""
    global _CHAIN_REGISTRY, _CHAIN_REGISTRY_LOADED
    _CHAIN_REGISTRY = None
    _CHAIN_REGISTRY_LOADED = False
