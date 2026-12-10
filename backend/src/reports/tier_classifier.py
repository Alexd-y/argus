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
from src.reports.renderers._redact import redact_evidence_text
from src.reports.replay_command_sanitizer import (
    SanitizeContext,
    sanitize_replay_command,
)
from src.reports.report_bundle import ReportTier

#: PoC dict keys and Finding string fields whose values may carry the tester's own
#: secrets (cookies, bearer/basic tokens, API keys) once the evidence fields are
#: populated. Redacted once here so no format can leak them (F0.5 / CRIT-REDACT-03).
_POC_REDACT_KEYS: Final[tuple[str, ...]] = (
    "request",
    "response",
    "raw_request",
    "raw_response",
    "extracted",
    # F2 / SEC-REDACT-URL — the affected-URL keys the Ragnarøk finding-view mappers
    # (finding_target / finding_evidence → matchedAt) read verbatim can carry
    # userinfo (user:pass@) or a token/key/secret/password query parameter. Redact
    # them here so the mapped URL / matchedAt is clean in every tier and format.
    "url",
    "affected_url",
    "request_url",
    "target_url",
    # F2 / SEC-REDACT-EVID — the PoC fields the Ragnarøk evidence mapper
    # (finding_evidence → _compose_evidence_summary / extractedResults) reads into the
    # card's Proof summary. observed_record/record feed the summary + extractedResults
    # at every tier; response_snippet is a raw-response slice and observation is a
    # free-text note — all can carry a Set-Cookie / bearer / token / password. Redact
    # here so whatever the summary shows is secret-scrubbed in every tier and format.
    "observed_record",
    "record",
    "response_snippet",
    "observation",
    "summary",
)
_FINDING_REDACT_FIELDS: Final[tuple[str, ...]] = (
    "raw_request",
    "raw_response",
    "tool_output_excerpt",
    # SEC-REDACT-EVID — read into the Full-Report evidence summary (raw_ok-gated);
    # scrubbed here so a secret in the exploit note never reaches the rendered summary.
    "exploit_summary",
    # F2 / SEC-REDACT-URL — affected_endpoint feeds the card's Affected Asset line,
    # matchedAt and the CSV endpoint column; affected_asset can hold a URL via the
    # PoC ``host`` fallback. Both may carry credentials in the URL; redact at
    # projection (clean hosts/paths pass through unchanged, the transform is idempotent).
    "affected_endpoint",
    "affected_asset",
)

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
    # F0.4 / MISS-LOCKED-TARGET-02 / TIER-MID-05 — the affected asset, the detecting
    # tool and the HTTP exchange are the paid writeup's location/evidence and MUST NOT
    # survive on a locked (Overview non-teaser) finding. Keys absent from the model are
    # skipped by ``_apply_clear``; the JSON builder also emits an all-null target block
    # for locked findings (defence in depth, admin/raw path included).
    "affected_asset": None,
    "affected_endpoint": None,
    "affected_parameter": None,
    "tool_name": None,
    "tool_command": None,
    "http_method": None,
    "response_status": None,
    "response_headers": None,
}
#: Keys cleared ONLY on a LOCKED finding (free-tier non-teaser): the affected asset,
#: the detecting tool and the HTTP exchange. A SHORT finding is a PAID (Asgard
#: medium/low/info) finding, so the customer is entitled to its own affected asset —
#: SHORT loses the proof/fix detail but keeps the target.
_LOCKED_ONLY_CLEAR_KEYS: Final[frozenset[str]] = frozenset(
    {
        "affected_asset",
        "affected_endpoint",
        "affected_parameter",
        "tool_name",
        "tool_command",
        "http_method",
        "response_status",
        "response_headers",
    }
)
#: SHORT findings (Asgard medium/low/info) keep a truncated description AND their own
#: target, but lose every step list / proof / fix detail.
_SHORT_CLEAR: Final[dict[str, Any]] = {
    k: v
    for k, v in _LOCKED_CLEAR.items()
    if k != "description" and k not in _LOCKED_ONLY_CLEAR_KEYS
}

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
# dark-web intel, capped at SUSPECTED). Matched case-insensitively on the resolved
# source tool.
_MIDGARD_EXCLUDED_TOOLS: Final[frozenset[str]] = frozenset({"spiderfoot"})


def _resolve_source_tool(f: Finding) -> str:
    """Resolve *f*'s producing tool (lower-cased; ``""`` when unknown).

    F3.8 — on production data ``tool_name`` is frequently empty; the detecting
    tool is recorded on ``provenance.source_tool`` or inside
    ``proof_of_concept.tool`` instead. The §A4 source exclusion MUST consult all
    three, in that priority order, or it silently fails OPEN for exactly the
    passive sources (e.g. SpiderFoot) it exists to bar from the free tier.
    """
    name = (getattr(f, "tool_name", "") or "").strip()
    if name:
        return name.lower()
    prov = getattr(f, "provenance", None)
    if isinstance(prov, dict):
        src = prov.get("source_tool")
        if isinstance(src, str) and src.strip():
            return src.strip().lower()
    poc = getattr(f, "proof_of_concept", None)
    if isinstance(poc, dict):
        tool = poc.get("tool") or poc.get("tool_name")
        if isinstance(tool, str) and tool.strip():
            return tool.strip().lower()
    return ""


def _is_midgard_excluded_source(f: Finding) -> bool:
    """True if *f* comes from a source barred from the free Midgard tier."""
    return _resolve_source_tool(f) in _MIDGARD_EXCLUDED_TOOLS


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
        # F0.5 / CRIT-REDACT-03 — redact any secret (cookie, bearer/basic token,
        # API key, password) that the HTTP proof / extracted results carry. The
        # Ragnarøk renderers print these verbatim and never call a redactor.
        for key in _POC_REDACT_KEYS:
            val = new_poc.get(key)
            if isinstance(val, str) and val:
                red = redact_evidence_text(val)
                if red != val:
                    new_poc[key] = red
                    needs_clone = True
            elif isinstance(val, list) and any(isinstance(v, str) for v in val):
                red_list = [redact_evidence_text(v) if isinstance(v, str) else v for v in val]
                if red_list != val:
                    new_poc[key] = red_list
                    needs_clone = True

    update: dict[str, Any] = {}
    if needs_clone and new_poc is not None:
        update["proof_of_concept"] = new_poc
    # F0.5 — redact the top-level evidence string fields too (raw_request /
    # raw_response / tool_output_excerpt), which the Full Report proof block prints.
    fields = type(f).model_fields
    for field in _FINDING_REDACT_FIELDS:
        if field in fields:
            val = getattr(f, field, None)
            if isinstance(val, str) and val:
                red = redact_evidence_text(val)
                if red != val:
                    update[field] = red

    if not update:
        return f
    return f.model_copy(update=update)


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
    visibility = {(getattr(f, "finding_id", "") or ""): VISIBILITY_FULL for f in sanitised_findings}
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
