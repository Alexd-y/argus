"""F4.14 — PDF metadata (the HTML-head half that the PDF engines fold into the file).

The document <title> is ``External Security Assessment — {Document} — {Client}`` and the
head carries Author, Subject (description), Keywords and CreationDate (dcterms.created)
meta tags. The tagged/outline flags and ``pdfinfo Tagged: yes`` are verified on a
render-capable host; this test pins the deterministic source the engines read.
"""

from __future__ import annotations

import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="svalbard.ca",
        tenant_id="t1",
        scan_id="scan-md",
        created_at="2026-11-28T14:02:00Z",
        summary=ReportSummary(critical=1, high=0, medium=0, low=0, info=0),
        findings=[
            Finding(
                finding_id="c1",
                severity="critical",
                title="Remote code execution",
                description="Paid detail. " * 6,
                recommendation="Patch.",
                cwe="CWE-94",
                cvss=9.6,
                affected_endpoint="https://api.svalbard.ca/x",
            )
        ],
        technologies=[],
    )


def _ctx() -> dict:
    return {
        "domain": "svalbard.ca",
        "clientName": "Svalbard Co",
        "completedAt": "2026-11-28T14:02:00Z",
        "brand": {"company": "Svalbard Security"},
    }


def _head(document: str) -> str:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    html = render_document_html(projected, tier="valhalla", document=document, context=_ctx())
    return html[: html.index("</head>")]


def test_title_includes_document_and_client() -> None:
    head = _head("executive_summary")
    m = re.search(r"<title>(.*?)</title>", head)
    assert m
    assert m.group(1) == "External Security Assessment — Executive Summary — Svalbard Co"


def test_head_carries_author_subject_keywords_created() -> None:
    head = _head("full_report")
    assert '<meta name="author" content="Svalbard Security"/>' in head
    assert '<meta name="description" content="External security assessment of svalbard.ca' in head
    assert '<meta name="keywords" content="security assessment, external, svalbard.ca' in head
    assert '<meta name="dcterms.created" content="2026-11-28T14:02:00Z"/>' in head


def test_no_client_still_titles_cleanly() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    # No clientName in ctx → client falls back to the domain, so the title still ends
    # with a real party (never a dangling em dash).
    html = render_document_html(
        projected, tier="valhalla", document="fix_actions", context={"domain": "svalbard.ca"}
    )
    m = re.search(r"<title>(.*?)</title>", html)
    assert m and not m.group(1).rstrip().endswith("—")
