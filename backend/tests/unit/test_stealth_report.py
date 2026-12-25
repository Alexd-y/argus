"""§10 report v2 — stealth-review extraction + chain/stealth partial rendering."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from src.reports.data_collector import PhaseOutputRow, extract_stealth_review

TEMPLATES = Path(__file__).resolve().parents[2] / "src" / "reports" / "templates" / "reports"

_REVIEW = {
    "delivered": True,
    "score": 0.85,
    "detections": ["EDR alerted on mshta.exe"],
    "adjustments": {"tempo": "slower", "user_agent": "custom"},
    "llm_reviewed": True,
    "notes": "telemetry clean except one EDR hit",
}

_CHAIN = {
    "chain_id": "c1",
    "template_id": "external-web",
    "budget_max_steps": 18,
    "summary": "External web chain",
    "steps": [
        {
            "step_id": "s1",
            "phase": "recon",
            "depth": 0,
            "tool": "nuclei",
            "hypothesis": "exposed admin panel",
            "expected_evidence": "200 on /rest-admin",
            "mitre_technique": "T1190",
            "status": "completed",
            "output_excerpt": "HTTP 200",
            "skip_reason": None,
        }
    ],
    "attck_heatmap": {"T1190": 1},
    "attck_other_techniques": [],
    "phases_covered": {"recon": 1},
    "remediation": ["patch nuclei step"],
}


def _env() -> Environment:
    return Environment(loader=FileSystemLoader(str(TEMPLATES)), undefined=StrictUndefined)


def test_extract_returns_review_from_post_exploitation():
    rows = [
        PhaseOutputRow(phase="exploitation", output_data={"x": 1}),
        PhaseOutputRow(phase="post_exploitation", output_data={"stealth_review": _REVIEW}),
    ]
    assert extract_stealth_review(rows) == _REVIEW


def test_extract_empty_when_gate_off_or_absent():
    assert extract_stealth_review([]) == {}
    assert (
        extract_stealth_review([PhaseOutputRow(phase="post_exploitation", output_data=None)]) == {}
    )
    assert (
        extract_stealth_review(
            [PhaseOutputRow(phase="post_exploitation", output_data={"stealth_review": {}})]
        )
        == {}
    )
    assert (
        extract_stealth_review(
            [PhaseOutputRow(phase="exploitation", output_data={"stealth_review": _REVIEW})]
        )
        == {}
    )


def test_partial_renders_chains_and_stealth():
    html = (
        _env()
        .get_template("partials/chain_and_stealth.html.j2")
        .render(chain_sections=[_CHAIN], stealth_review=_REVIEW)
    )
    assert "Attack Chains" in html
    assert "external-web" in html
    assert "T1190" in html
    assert "nuclei" in html
    assert "Stealth Review" in html
    assert "0.85" in html
    assert "EDR alerted" in html
    assert "tempo: slower" in html
    assert "patch nuclei step" in html


def test_partial_hidden_when_both_empty():
    html = (
        _env()
        .get_template("partials/chain_and_stealth.html.j2")
        .render(chain_sections=[], stealth_review={})
    )
    assert "chain-stealth" not in html


def test_partial_remediation_absent_for_free_tier():
    chain_no_rem = {**_CHAIN, "remediation": []}
    html = (
        _env()
        .get_template("partials/chain_and_stealth.html.j2")
        .render(chain_sections=[chain_no_rem], stealth_review={})
    )
    assert "Step-by-step remediation" not in html
