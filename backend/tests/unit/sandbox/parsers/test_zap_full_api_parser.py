"""ZAP full-scan / api-scan parsers (PROMPT-selfhosted-stack §A2).

zap-full-scan.py and zap-api-scan.py emit the same site[].alerts[] JSON shape as
the baseline; the parsers differ only in the canonical report filename and run an
active scan. Fail-soft on empty/garbage input.
"""
from __future__ import annotations

import json
from pathlib import Path

from src.pipeline.contracts.finding_dto import ConfidenceLevel, FindingCategory
from src.sandbox.parsers.zap_baseline_parser import (
    parse_zap_api_scan_json,
    parse_zap_baseline_json,
    parse_zap_full_scan_json,
)


def _zap_report(uri: str = "https://t.example/login", confidence: str = "3") -> dict:
    return {
        "@version": "2.14.0",
        "site": [
            {
                "@name": "https://t.example",
                "alerts": [
                    {
                        "pluginid": "40018",
                        "alert": "SQL Injection",
                        "name": "SQL Injection",
                        "riskcode": "3",
                        "confidence": confidence,
                        "cweid": "89",
                        "instances": [
                            {
                                "uri": uri,
                                "method": "POST",
                                "param": "q",
                                "attack": "q=1' OR '1'='1",
                                "evidence": "' OR '1'='1",
                            }
                        ],
                        "desc": "<p>SQL injection</p>",
                        "solution": "<p>Parameterise queries.</p>",
                        "reference": "https://owasp.org/",
                    }
                ],
            }
        ],
    }


def test_full_scan_reads_zap_full_canonical(tmp_path: Path) -> None:
    (tmp_path / "zap_full.json").write_text(json.dumps(_zap_report()), encoding="utf-8")
    findings = parse_zap_full_scan_json(b"", b"", tmp_path, "zap_full_scan")
    assert len(findings) == 1
    assert findings[0].category is FindingCategory.SQLI


def test_api_scan_reads_zap_api_canonical(tmp_path: Path) -> None:
    (tmp_path / "zap_api.json").write_text(json.dumps(_zap_report()), encoding="utf-8")
    findings = parse_zap_api_scan_json(b"", b"", tmp_path, "zap_api_scan")
    assert len(findings) == 1


def test_full_scan_empty_returns_empty(tmp_path: Path) -> None:
    assert parse_zap_full_scan_json(b"", b"", tmp_path, "zap_full_scan") == []


def test_full_scan_garbage_returns_empty(tmp_path: Path) -> None:
    assert parse_zap_full_scan_json(b"{not json", b"", tmp_path, "zap_full_scan") == []


def test_api_scan_garbage_returns_empty(tmp_path: Path) -> None:
    assert parse_zap_api_scan_json(b"\x00\xff garbage", b"", tmp_path, "zap_api_scan") == []


# --- Active-scan confidence policy (operator decision 2026-11-30) ------------------
# ZAP full-scan / api-scan actively send attack payloads (the alert instance carries
# the `attack` + `evidence` it fired), so an operator ruling elevates active-scan
# findings to CONFIRMED. The passive baseline keeps ZAP's own mapped confidence.


def test_full_scan_forces_confirmed_regardless_of_mapped_confidence(tmp_path: Path) -> None:
    # confidence="1" maps to SUSPECTED on the baseline; the active full scan forces CONFIRMED.
    report = _zap_report(confidence="1")
    (tmp_path / "zap_full.json").write_text(json.dumps(report), encoding="utf-8")
    findings = parse_zap_full_scan_json(b"", b"", tmp_path, "zap_full_scan")
    assert len(findings) == 1
    assert findings[0].confidence is ConfidenceLevel.CONFIRMED


def test_api_scan_forces_confirmed_regardless_of_mapped_confidence(tmp_path: Path) -> None:
    report = _zap_report(confidence="1")
    (tmp_path / "zap_api.json").write_text(json.dumps(report), encoding="utf-8")
    findings = parse_zap_api_scan_json(b"", b"", tmp_path, "zap_api_scan")
    assert len(findings) == 1
    assert findings[0].confidence is ConfidenceLevel.CONFIRMED


def test_baseline_passive_is_not_forced_confirmed(tmp_path: Path) -> None:
    # Regression guard: the passive baseline must NOT inherit the active-scan floor.
    report = _zap_report(confidence="1")
    (tmp_path / "zap_baseline.json").write_text(json.dumps(report), encoding="utf-8")
    findings = parse_zap_baseline_json(b"", b"", tmp_path, "zap_baseline")
    assert len(findings) == 1
    assert findings[0].confidence is ConfidenceLevel.SUSPECTED
