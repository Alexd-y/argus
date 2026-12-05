"""ARG-024 / ARG-025 — Pure tier filter for ``ReportData``.

The classifier takes the *full* ``ReportData`` collected by the report
pipeline and projects it to the subset visible at a given ``ReportTier``:

* **Midgard** (CISO / exec): only summary counts, severity rollup, top-N
  critical findings, and OWASP alignment. AI text, exploit chains, raw
  artefact dumps, evidence and screenshots are **stripped**.
* **Asgard** (security team — ARG-025): adds full findings, remediation
  hints and **sanitised** reproducer recipes — every reproducer ``argv``
  embedded in a finding's PoC is run through
  :func:`src.reports.replay_command_sanitizer.sanitize_replay_command`
  before the projected data leaves this function.
* **Valhalla** (leadership-technical, Cycle 4): adds AI exploit chains,
  hardening roadmap and zero-day potential.

Why a separate module?
    The classifier is pure (input → output, no I/O, no DB) and fully
    deterministic. Wiring it as a separate function keeps
    :class:`ReportService` thin and lets us assert tier guarantees in unit
    tests without standing up the full Jinja pipeline.

Security guardrails
    * The classifier never *adds* fields to ``ReportData``; it only redacts.
      A bug here cannot leak data the caller did not already pass in.
    * Midgard projection drops ``evidence``, ``screenshots``,
      ``raw_artifacts``, ``timeline``, ``phase_outputs`` — those are the
      most likely carriers of secrets / credentials and are NEVER required
      for an executive summary.
    * Asgard projection sanitises every reproducer command and every
      reproducer string sitting inside a finding's PoC payload — the
      sanitiser strips bearer tokens, AWS keys, NT/LM hashes, destructive
      flags and reverse-shell payloads (NIST SP 800-204D §5.1.4).
    * The function returns a *new* ``ReportData`` instance; the input is
      never mutated. Frozen dataclasses are not used here because
      ``ReportData`` is itself a mutable dataclass — so we explicitly
      ``replace(...)`` every field we touch.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from typing import Any, Final

from src.api.schemas import Finding
from src.reports.generators import ReportData
from src.reports.replay_command_sanitizer import (
    SanitizeContext,
    sanitize_replay_command,
)
from src.reports.report_bundle import ReportTier

# Midgard "top-N critical" cap. Backlog/dev1_md §15 says top-10; we keep the
# constant here so Asgard / Valhalla can raise it without touching tests.
MIDGARD_TOP_FINDINGS: Final[int] = 10


# Severity rank used to surface only the most urgent findings on the
# Midgard cover page. Matches ``generators._SEVERITY_RANK`` byte-for-byte —
# duplicated here to avoid importing private symbols across modules.
_SEVERITY_RANK: Final[dict[str, int]] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}


def _finding_priority_key(f: Finding) -> tuple[int, float, str, str]:
    """Sort key for "most urgent first": severity → CVSS → title → CWE."""
    sev_rank = _SEVERITY_RANK.get((f.severity or "").lower().strip(), 99)
    cvss = -float(f.cvss) if f.cvss is not None else 0.0
    title = (f.title or "").lower()
    cwe = f.cwe or ""
    return (sev_rank, cvss, title, cwe)


def _top_n_findings(findings: list[Finding], n: int) -> list[Finding]:
    """Return the ``n`` most urgent findings (deterministic ordering)."""
    if n <= 0 or not findings:
        return []
    return sorted(findings, key=_finding_priority_key)[:n]


# --------------------------------------------------------------------------- #
# Ragnarøk §3 — per-finding visibility projection. The three visibility states
# drive both the renderers (full card / short row / Locked card) and the actual
# stripping of paid detail from the Finding objects, so NO format can leak the
# paid content of a non-"full" finding (the leak contract covers rendered bytes).
# --------------------------------------------------------------------------- #
VISIBILITY_FULL: Final[str] = "full"
VISIBILITY_SHORT: Final[str] = "short"
VISIBILITY_LOCKED: Final[str] = "locked"

#: Paid / sensitive Finding fields cleared on a LOCKED finding (Midgard non-teaser).
#: Only title/severity/cwe/cvss/weakness-id/risk-score survive to render the
#: Locked card header. Keys absent from the model are skipped.
_LOCKED_CLEAR: Final[dict[str, Any]] = {
    "description": "",
    "recommendation": None,
    "exploit_summary": None,
    "proof_of_concept": None,
    "reproducible_steps": None,
    "raw_request": None,
    "raw_response": None,
    "browser_proof_url": None,
    "manual_validation_result": None,
    "verification_command": None,
    "tool_output_excerpt": None,
    "observed_impact": None,
    "acceptance_criteria": None,
    "applicability_notes": None,
    "evidence_refs": [],
    "retest_result": None,
}
#: SHORT findings (Asgard medium/low/info) keep a truncated description but lose
#: every step list / proof / fix detail.
_SHORT_CLEAR: Final[dict[str, Any]] = {k: v for k, v in _LOCKED_CLEAR.items() if k != "description"}

_SHORT_DESC_LIMIT: Final[int] = 240


def _apply_clear(f: Finding, clear: dict[str, Any]) -> Finding:
    """Return a copy of *f* with the given paid fields cleared (model-safe)."""
    update = {k: v for k, v in clear.items() if k in type(f).model_fields}
    return f.model_copy(update=update) if update else f


def _short_description(text: str | None, limit: int = _SHORT_DESC_LIMIT) -> str:
    """Collapse whitespace and truncate to one short sentence / ``limit`` chars."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    cut = t[:limit]
    for sep in (". ", "! ", "? "):
        i = cut.rfind(sep)
        if i > 60:
            return cut[: i + 1].strip()
    return cut.rsplit(" ", 1)[0].rstrip(",;:") + "…"


def _strip_to_locked(f: Finding) -> Finding:
    return _apply_clear(f, _LOCKED_CLEAR)


def _strip_to_short(f: Finding) -> Finding:
    f2 = _apply_clear(f, _SHORT_CLEAR)
    if "description" in type(f2).model_fields:
        short = _short_description(getattr(f2, "description", None))
        if short != (getattr(f2, "description", None) or ""):
            f2 = f2.model_copy(update={"description": short})
    return f2


def _is_crit_or_high(f: Finding) -> bool:
    return _SEVERITY_RANK.get((f.severity or "").lower().strip(), 99) <= 1


def classify_for_tier(
    data: ReportData,
    tier: ReportTier,
    *,
    sanitize_context: SanitizeContext | None = None,
) -> ReportData:
    """Project ``data`` to the subset visible at the requested ``tier``.

    Pure function: no I/O, no DB, no logging of payload contents. The
    result is a *new* ``ReportData``; ``data`` is never mutated.

    ``sanitize_context`` is forwarded to the Asgard projection so the
    sanitiser can honour operator-supplied canary tokens, additional
    endpoints and an explicit asset URL. When ``None`` we fall back to
    a minimal context built from ``data.target``.
    """
    if tier is ReportTier.MIDGARD:
        return _project_midgard(data, sanitize_context=sanitize_context)
    if tier is ReportTier.ASGARD:
        return _project_asgard(data, sanitize_context=sanitize_context)
    if tier is ReportTier.VALHALLA:
        return _project_valhalla(data, sanitize_context=sanitize_context)
    raise ValueError(f"Unknown ReportTier: {tier!r}")


# §A4 — tools whose findings never reach the free Midgard tier (passive OSINT /
# dark-web intel, capped at SUSPECTED). Matched case-insensitively on tool_name.
_MIDGARD_EXCLUDED_TOOLS: Final[frozenset[str]] = frozenset({"spiderfoot"})


def _is_midgard_excluded_source(f: Finding) -> bool:
    """True if *f* comes from a source barred from the free Midgard tier."""
    return (getattr(f, "tool_name", "") or "").strip().lower() in _MIDGARD_EXCLUDED_TOOLS


def _project_midgard(
    data: ReportData,
    *,
    sanitize_context: SanitizeContext | None = None,
) -> ReportData:
    """Strip everything beyond exec-summary essentials.

    ARG-031 — also runs the sanitiser over reproducer fields as a
    defence-in-depth measure: even though the Midgard view collapses
    to a top-N findings list, the JSON / SARIF / JUnit emissions still
    surface ``proof_of_concept`` blocks. Sanitising at the classifier
    keeps the secret-leak contract uniform across all three tiers.
    The sanitiser is idempotent so the change is purely additive.
    """
    ctx = sanitize_context or SanitizeContext(target=data.target or "")
    # B3 (product decision 2026-10-30): the free Midgard report lists EVERY finding
    # in the inventory (title/severity/CWE/CVSS only — leak-safe), not a top-10
    # subset, so the severity rollup and executive total reflect the true totals.
    # The paid tiers remain the upsell for per-finding detail; the teaser is still
    # a single finding selected downstream in build_free_payload.
    # §A4: passive-OSINT / dark-web sources (e.g. SpiderFoot) are capped at
    # SUSPECTED and MUST NOT reach the free Midgard tier — drop them fail-closed
    # by source tool before projection.
    visible = [f for f in data.findings if not _is_midgard_excluded_source(f)]
    sanitised = [_sanitise_finding(f, sanitize_ctx=ctx) for f in visible]
    # NB: exploit_demonstrated/exploit_summary are deliberately LEFT INTACT on the
    # candidate set for teaser selection below. The free-payload teaser gate
    # (_is_safe_teaser_candidate in midgard_free) reads exploit_demonstrated to
    # exclude proven-exploit findings from the free sample — clearing it before
    # selection would blind that gate (fail-open).
    #
    # §3: the free Midgard tier shows exactly ONE full teaser finding; every other
    # finding becomes a Locked card (title / severity / weakness-id / risk-score
    # only). We mark per-finding visibility AND strip the paid detail from the
    # locked findings right here, so no downstream format can leak it.
    from src.reports.midgard_free import select_teaser_finding  # lazy: avoid import cycle

    teaser = select_teaser_finding(sanitised)
    projected: list[Finding] = []
    visibility: dict[str, str] = {}
    for f in sanitised:
        fid = getattr(f, "finding_id", "") or ""
        # Identity match: select_teaser_finding returns one of these objects, so
        # this is robust even when finding_id is empty (tests / legacy rows).
        if teaser is not None and f is teaser:
            visibility[fid] = VISIBILITY_FULL
            projected.append(f)
        else:
            visibility[fid] = VISIBILITY_LOCKED
            projected.append(_strip_to_locked(f))
    return replace(
        data,
        findings=projected,
        finding_visibility=visibility,
        timeline=[],
        phase_outputs=[],
        evidence=[],
        screenshots=[],
        ai_insights=[],
        executive_summary=data.executive_summary,
        remediation=[],
        raw_artifacts=[],
        hibp_pwned_password_summary=None,
        # Dark Web Monitoring is a PAID capability — stripped from the free tier.
        dark_web_monitoring=None,
    )


def _project_asgard(
    data: ReportData, *, sanitize_context: SanitizeContext | None = None
) -> ReportData:
    """Asgard tier — full findings + remediation + sanitised reproducer + timeline.

    ARG-025: every reproducer command embedded in a finding's PoC payload
    is passed through :func:`sanitize_replay_command`. Both shapes are
    handled:

    * ``proof_of_concept["replay_command"]`` (``list[str]``) — sanitised
      element-wise and re-stored.
    * ``proof_of_concept["reproducer"]`` (``str``) — split on whitespace
      so the sanitiser sees per-token spans, sanitised, then re-joined
      with single spaces. The string form is best-effort only; callers
      that care about exact quoting MUST use the list form.

    Raw artefact dumps and HIBP password summaries remain stripped — the
    Asgard tier is for the security team, not for incident-response /
    forensic export (those live in Valhalla and a separate IR pipeline).

    ``sanitize_context`` lets callers thread operator-supplied canary
    tokens / extra endpoints through to the sanitiser. When omitted, a
    minimal context derived from ``data.target`` is used.
    """
    ctx = sanitize_context or SanitizeContext(target=data.target or "")
    sanitised_findings = [_sanitise_finding(f, sanitize_ctx=ctx) for f in data.findings]
    # §3: Asgard shows FULL cards for critical + high; medium / low / info collapse
    # to a title row + short description with NO fix / proof detail. Mark visibility
    # and strip the paid detail from the short findings in place (leak contract).
    projected: list[Finding] = []
    visibility: dict[str, str] = {}
    for f in sanitised_findings:
        fid = getattr(f, "finding_id", "") or ""
        if _is_crit_or_high(f):
            visibility[fid] = VISIBILITY_FULL
            projected.append(f)
        else:
            visibility[fid] = VISIBILITY_SHORT
            projected.append(_strip_to_short(f))
    return replace(
        data,
        findings=projected,
        finding_visibility=visibility,
        # Asgard reads as a customer-facing brief: the pipeline timeline / phase
        # outputs are phase-artefact noise and stay Valhalla-only (prompt §2 /
        # A-asgard-paid §7.2). Drop them by default.
        timeline=[],
        phase_outputs=[],
        # Evidence/screenshot OBJECT-KEY registers are the raw dump the Asgard
        # customer must not see; per-finding written evidence is rebuilt from the
        # Finding fields by ``asgard_paid.build_asgard_payload``.
        evidence=[],
        screenshots=[],
        ai_insights=data.ai_insights if isinstance(data.ai_insights, list) else [data.ai_insights],
        executive_summary=data.executive_summary,
        remediation=data.remediation if isinstance(data.remediation, list) else [data.remediation],
        raw_artifacts=[],
        # Asgard now sells leaked-credential (dark-web) monitoring, so the tier
        # keeps the HIBP *summary* (counts + status only; the renderer never
        # writes plaintext secrets — see ``asgard_paid.build_dark_web_summary``).
        hibp_pwned_password_summary=data.hibp_pwned_password_summary,
        dark_web_monitoring=data.dark_web_monitoring,
    )


def _sanitise_finding(f: Finding, *, sanitize_ctx: SanitizeContext) -> Finding:
    """Return a copy of ``f`` whose reproducer fields have been sanitised.

    The sanitiser is **idempotent**: a Finding that has already been
    processed will round-trip with byte-identical output. Findings
    without a PoC payload are returned unchanged (no allocation).
    """
    poc = f.proof_of_concept
    needs_clone = False
    new_poc: dict[str, Any] | None = None

    if isinstance(poc, dict):
        new_poc = deepcopy(poc)
        replay = new_poc.get("replay_command")
        if isinstance(replay, list) and all(isinstance(t, str) for t in replay):
            sanitised = sanitize_replay_command(list(replay), sanitize_ctx)
            if sanitised != replay:
                new_poc["replay_command"] = sanitised
                needs_clone = True
        text = new_poc.get("reproducer")
        if isinstance(text, str) and text.strip():
            argv = text.split()
            sanitised_argv = sanitize_replay_command(argv, sanitize_ctx)
            new_text = " ".join(sanitised_argv)
            if new_text != text:
                new_poc["reproducer"] = new_text
                needs_clone = True

    if not needs_clone:
        return f
    return f.model_copy(update={"proof_of_concept": new_poc})


def _project_valhalla(
    data: ReportData,
    *,
    sanitize_context: SanitizeContext | None = None,
) -> ReportData:
    """Valhalla tier (ARG-031) — executive / business-impact lens.

    Same data envelope as the legacy pass-through (AI exploit chains,
    zero-day, hardening, raw artefacts, HIBP summary all preserved) BUT
    we now run every reproducer ``argv`` through
    :func:`sanitize_replay_command` mirroring Asgard. Rationale:

    * Valhalla is consumed by C-suite / Board readers who must NOT see
      raw secrets or destructive flags even in supporting evidence.
    * Defence-in-depth: ARG-030's secret-leak contract test is being
      extended to cover Valhalla (660 → 990 cases). Sanitising at the
      classifier ensures callers cannot bypass the contract by skipping
      :func:`assemble_valhalla_sections`.

    The sanitiser is idempotent so this is safe to chain after
    Asgard-style projections without introducing drift.
    """
    ctx = sanitize_context or SanitizeContext(target=data.target or "")
    sanitised_findings = [_sanitise_finding(f, sanitize_ctx=ctx) for f in data.findings]
    # §3: Valhalla renders EVERY finding in full (incl. low/info) — all "full".
    visibility = {
        (getattr(f, "finding_id", "") or ""): VISIBILITY_FULL for f in sanitised_findings
    }
    return replace(
        data,
        findings=sanitised_findings,
        finding_visibility=visibility,
        timeline=list(data.timeline),
        phase_outputs=list(data.phase_outputs),
        evidence=list(data.evidence),
        screenshots=list(data.screenshots),
        ai_insights=data.ai_insights if isinstance(data.ai_insights, list) else [data.ai_insights],
        executive_summary=data.executive_summary,
        remediation=data.remediation if isinstance(data.remediation, list) else [data.remediation],
        raw_artifacts=list(data.raw_artifacts),
        hibp_pwned_password_summary=data.hibp_pwned_password_summary,
        dark_web_monitoring=data.dark_web_monitoring,
    )


__all__ = [
    "MIDGARD_TOP_FINDINGS",
    "VISIBILITY_FULL",
    "VISIBILITY_SHORT",
    "VISIBILITY_LOCKED",
    "classify_for_tier",
]
