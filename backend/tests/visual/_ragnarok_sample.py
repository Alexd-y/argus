"""Test adapter: load the canonical ``sample_report.json`` (ragnarok schema
2.1.0) back into an ARGUS :class:`ReportData` so the renderers can reproduce the
reference documents (PROMPT-ragnarok-report-suite §6.2).

The sample is the machine export of a finished assessment; this is the inverse
of ``build_ragnarok_json`` — it populates exactly the Finding attributes the
renderers read via ``getattr`` (see ``renderers/ragnarok_json.py``), so a
round-trip through ``classify_for_tier`` + any renderer yields the same content.
``Finding`` ignores unknown kwargs by default, so a small ``extra="allow"``
subclass is used to carry the non-core attributes (recommendation, references,
tags, port, …).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import ConfigDict
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary

SAMPLE_PATH = (
    Path(__file__).resolve().parents[2].parent
    / "docs"
    / "develop"
    / "report-design-reference"
    / "sample_report.json"
)


class FixtureFinding(Finding):
    """A Finding that retains the extra attributes the renderers read via
    ``getattr`` (recommendation/references/tags/cve/ip_address/port/…)."""

    model_config = ConfigDict(extra="allow")


def _first(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _id_token(value: Any) -> str | None:
    """Flatten a ragnarok classification entry (``{"id","name"}`` or a plain
    string / list) down to its identifier token."""
    v = _first(value)
    if isinstance(v, dict):
        v = v.get("id") or v.get("name")
    return str(v) if v else None


def _cwe_token(value: Any) -> str | None:
    tok = _id_token(value)
    if not tok:
        return None
    return tok if tok.upper().startswith("CWE-") else f"CWE-{tok}"


def _owasp_token(value: Any) -> str | None:
    """The Finding.owasp_category Literal only accepts ``A01``..``A10``."""
    tok = _id_token(value)
    if not tok:
        return None
    m = re.match(r"(A0[1-9]|A10)", tok.upper())
    return m.group(1) if m else None


def _finding_from_ragnarok(raw: dict[str, Any]) -> FixtureFinding:
    rg = raw.get("ragnarok") or {}
    tgt = raw.get("target") or {}
    cls = raw.get("classification") or {}
    ev = raw.get("evidence") or {}
    rem = raw.get("remediation") or {}
    http = ev.get("http") or []
    # evidence.http entries are {title, request, response} objects in the schema;
    # the renderer's raw_request/raw_response are plain strings.
    http0 = http[0] if http else {}
    if isinstance(http0, dict):
        raw_request = http0.get("request")
        raw_response = http0.get("response")
    else:
        raw_request = http[0] if len(http) > 0 else None
        raw_response = http[1] if len(http) > 1 else None
    return FixtureFinding(
        finding_id=str(raw.get("id") or rg.get("weaknessId") or ""),
        severity=str(rg.get("severity") or "info"),
        title=str(rg.get("title") or ""),
        description=str(rg.get("description") or rg.get("summary") or ""),
        cwe=_cwe_token(cls.get("cwe")),
        cve=_id_token(cls.get("cve")),
        owasp_category=_owasp_token(cls.get("owasp")),
        tags=list(cls.get("tags") or []),
        cvss=rg.get("riskScore"),
        observed_impact=rg.get("impact"),
        recommendation=rem.get("solution"),
        reproducible_steps="\n".join(str(s) for s in (rem.get("steps") or [])),
        references=list(rem.get("references") or []),
        # VAL-ID-20 — carry the sample's stored identity so the visual replay
        # reproduces the reference category/type/id exactly (the renderer honours an
        # explicit RGN id and category); the mapping would otherwise re-derive them.
        category=rg.get("category"),
        weakness_type=rg.get("weaknessType"),
        weakness_id=rg.get("weaknessId"),
        # FA-M06 — do NOT pass owner_team. suggested_owner must derive the owner from
        # the category + asset/keyword rules (proven against all 55 findings by
        # test_ragnarok_sample_oracle); feeding it here would mask a regression.
        acceptance_criteria=rem.get("validation"),
        verification_command=rem.get("validation"),
        affected_asset=tgt.get("resource") or tgt.get("host"),
        affected_endpoint=tgt.get("url") or tgt.get("hostname"),
        affected_parameter=tgt.get("path"),
        ip_address=tgt.get("ipAddress"),
        port=tgt.get("port"),
        protocol=tgt.get("protocol"),
        scheme=tgt.get("scheme"),
        raw_request=raw_request,
        raw_response=raw_response,
        tool_name=_first(ev.get("assessmentMethod")),
        proof_of_concept={"extracted": ev.get("extractedResults") or []},
    )


def load_sample_report_data() -> ReportData:
    """Build a :class:`ReportData` from ``sample_report.json`` (all 55 findings,
    dark web and the summary histogram). Subdomains are supplied to renderers via
    :func:`sample_context`."""
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    sev = (data.get("summary") or {}).get("bySeverity") or {}
    report = data.get("report") or {}
    scope = report.get("scope") or {}
    findings = [_finding_from_ragnarok(f) for f in (data.get("findings") or [])]
    return ReportData(
        report_id="ragnarok-sample",
        target=str(scope.get("domain") or report.get("assessmentName") or "heimdall.demo"),
        tenant_id="fixture",
        summary=ReportSummary(
            critical=int(sev.get("critical", 0)),
            high=int(sev.get("high", 0)),
            medium=int(sev.get("medium", 0)),
            low=int(sev.get("low", 0)),
            info=int(sev.get("info", 0)),
        ),
        findings=findings,
        technologies=[],
        dark_web_monitoring=data.get("darkWeb") or None,
    )


def sample_context() -> dict[str, Any]:
    """Renderer context mirroring a production ``build_ragnarok_context`` result:
    every cover/summary key from the sample report plus the resolved brand and
    the subdomain appendix data (Valhalla-only)."""
    from src.reports.ragnarok_context import report_brand

    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    report = data.get("report") or {}
    scope = report.get("scope") or {}
    summary = data.get("summary") or {}
    client = (report.get("client") or {}).get("name") or "Heimdall-Demo"
    return {
        "domain": scope.get("domain") or "heimdall.demo",
        "clientName": client,
        "assessmentName": report.get("assessmentName"),
        "initiatedBy": report.get("initiatedBy"),
        "startedAt": report.get("startedAt"),
        "completedAt": report.get("completedAt"),
        "durationSeconds": report.get("durationSeconds"),
        "scanId": report.get("scanId") or (data.get("agent") or {}).get("scanId"),
        "hostsAssessed": scope.get("hostsAssessed"),
        "subdomainsDiscovered": summary.get("subdomainsDiscovered"),
        "assessmentBasis": summary.get("assessmentBasis"),
        "reportDate": report.get("reportDate") or report.get("completedAt"),
        "brand": report_brand(client=client),
        "subdomains": data.get("subdomains"),
    }


def sample_raw() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
