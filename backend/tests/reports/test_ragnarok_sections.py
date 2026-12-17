"""F3-A — the shared section registry: numbering is derived (1..n consecutive) and
HTML and Markdown render the SAME Full Report section list with identical numbers
(REAL-VAL-13 / VAL-MD-24). The Executive Summary / Fix Actions documents use
unnumbered H2s.
"""

from __future__ import annotations

import html
import re

from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_sections import build_sections
from src.reports.renderers.ragnarok_html import render_document_html
from src.reports.renderers.ragnarok_json import build_ragnarok_json
from src.reports.renderers.ragnarok_md import render_markdown
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

# F4.8 — h2 headings now carry an id anchor (<h2 id="sec-...">), so tolerate attributes.
_H2_HTML = re.compile(r'<h2(?:\s[^>]*)?>(?:<span class="num">([\d.]+)\.</span>)?(.*?)</h2>')
_H2_MD = re.compile(r"^## (?:(\d+)\.\s)?(.+)$", re.M)


def _data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="x.test",
        tenant_id="t1",
        summary=ReportSummary(critical=1, high=1, medium=1, low=0, info=0),
        findings=[
            Finding(
                finding_id="idc",
                severity="critical",
                title="Critical RDP exposed to the internet",
                description="Paid detail. " * 6,
                recommendation="Close the port.",
                cwe="CWE-16",
                cvss=9.1,
            ),
            Finding(
                finding_id="idh",
                severity="high",
                title="High missing CSP",
                description="d",
                cwe="CWE-693",
            ),
        ],
        technologies=[],
        dark_web_monitoring={
            "monitored": True,
            "query": "x.test",
            "summary": {"accounts": 1, "sources": 1, "plaintext": 0, "hashed": 1},
            "exposures": [
                {
                    "id": "DW-1",
                    "identity": "a@x.test",
                    "source": "combo",
                    "secretKind": "hashed",
                    "severity": "high",
                }
            ],
        },
    )


def _html_h2(blob: str) -> list[tuple[str, str]]:
    return [(num, html.unescape(title)) for num, title in _H2_HTML.findall(blob)]


def _md_h2(blob: str) -> list[tuple[str, str]]:
    return [(num, title.strip()) for num, title in _H2_MD.findall(blob)]


def test_build_sections_numbers_full_report_consecutively() -> None:
    doc = build_ragnarok_json(classify_for_tier(_data(), ReportTier.VALHALLA), tier="valhalla")
    sections = build_sections(doc, "valhalla", "full_report")
    numbers = [s.number for s in sections]
    assert numbers == [str(i) for i in range(1, len(sections) + 1)], numbers
    # Findings carries numbered children 2.1 Attack Surface, 2.2 Weakness Summary,
    # 2.3 Weakness Details (F3.3 inserts Attack Surface as 2.1).
    findings = next(s for s in sections if s.title == "Findings")
    assert [c.number for c in findings.children] == [
        f"{findings.number}.1",
        f"{findings.number}.2",
        f"{findings.number}.3",
    ]
    assert [c.title for c in findings.children] == [
        "Attack Surface",
        "Weakness Summary",
        "Weakness Details",
    ]


def test_full_report_h2_numbers_consecutive_in_html_and_md() -> None:
    for tier_str, rt in (("valhalla", ReportTier.VALHALLA), ("asgard", ReportTier.ASGARD)):
        projected = classify_for_tier(_data(), rt)
        html_doc = render_document_html(projected, tier=tier_str, document="full_report")
        md_doc = render_markdown(projected, tier=tier_str)
        html_h2 = _html_h2(html_doc)
        md_h2 = _md_h2(md_doc)
        # Numbers are 1..n consecutive in BOTH.
        html_nums = [n for n, _ in html_h2]
        md_nums = [n for n, _ in md_h2]
        assert html_nums == [str(i) for i in range(1, len(html_h2) + 1)], (tier_str, html_nums)
        assert md_nums == [str(i) for i in range(1, len(md_h2) + 1)], (tier_str, md_nums)
        # HTML and MD render the SAME section list with identical numbers + titles.
        assert html_h2 == md_h2, (tier_str, html_h2, md_h2)


def test_dropped_section_does_not_leave_a_numbering_gap() -> None:
    # Midgard has no Compliance section; numbering must stay 1..n with no gap.
    projected = classify_for_tier(_data(), ReportTier.MIDGARD)
    md_doc = render_markdown(projected, tier="midgard")
    nums = [n for n, _ in _md_h2(md_doc)]
    assert nums == [str(i) for i in range(1, len(nums) + 1)], nums
    assert "Compliance Relevance" not in md_doc


def test_executive_summary_and_fix_actions_documents_use_unnumbered_h2() -> None:
    projected = classify_for_tier(_data(), ReportTier.VALHALLA)
    for document in ("executive_summary", "fix_actions"):
        blob = render_document_html(projected, tier="valhalla", document=document)
        for num, _title in _html_h2(blob):
            assert num == "", f"{document} H2 should be unnumbered, got {num!r}"
