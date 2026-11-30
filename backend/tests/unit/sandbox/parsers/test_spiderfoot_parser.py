"""SpiderFoot JSON parser (§A4) — OSINT events capped at SUSPECTED, not Midgard."""
from __future__ import annotations

import json
from pathlib import Path

from src.pipeline.contracts.finding_dto import ConfidenceLevel
from src.sandbox.parsers.spiderfoot_parser import (
    EVIDENCE_SIDECAR_NAME,
    parse_spiderfoot_json,
)

_EVENTS = [
    {"type": "VULNERABILITY_CVE_CRITICAL", "data": "CVE-2021-44228", "module": "sfp_nuclei", "source": "host"},
    {"type": "EMAILADDR_COMPROMISED", "data": "a@t.example [breach:Collection1]", "module": "sfp_hibp", "source": "a@t.example"},
    {"type": "INTERNET_NAME", "data": "www.t.example", "module": "sfp_dnsresolve", "source": "t.example"},
]


def _write(tmp_path: Path) -> Path:
    (tmp_path / "spiderfoot.json").write_text(json.dumps(_EVENTS), encoding="utf-8")
    return tmp_path


def test_security_events_become_findings_infra_events_skipped(tmp_path: Path) -> None:
    findings = parse_spiderfoot_json(b"", b"", _write(tmp_path), "spiderfoot")
    # VULNERABILITY_* and EMAILADDR_COMPROMISED are findings; INTERNET_NAME is not.
    assert len(findings) == 2


def test_confidence_capped_at_suspected(tmp_path: Path) -> None:
    findings = parse_spiderfoot_json(b"", b"", _write(tmp_path), "spiderfoot")
    assert findings
    assert all(f.confidence is ConfidenceLevel.SUSPECTED for f in findings)


def test_empty_returns_empty(tmp_path: Path) -> None:
    assert parse_spiderfoot_json(b"", b"", tmp_path, "spiderfoot") == []


def test_garbage_returns_empty(tmp_path: Path) -> None:
    assert parse_spiderfoot_json(b"{not json", b"", tmp_path, "spiderfoot") == []


def test_reads_from_stdout_when_no_canonical_file(tmp_path: Path) -> None:
    findings = parse_spiderfoot_json(
        json.dumps(_EVENTS).encode("utf-8"), b"", tmp_path, "spiderfoot"
    )
    assert len(findings) == 2


def test_leaked_credential_data_is_redacted_in_sidecar(tmp_path: Path) -> None:
    secret = "hunter2-SuperSecretPassword"
    events = [
        {"type": "PASSWORD_COMPROMISED", "data": secret, "module": "sfp_hibp", "source": "a@t.example"}
    ]
    (tmp_path / "spiderfoot.json").write_text(json.dumps(events), encoding="utf-8")
    parse_spiderfoot_json(b"", b"", tmp_path, "spiderfoot")
    sidecar = (tmp_path / EVIDENCE_SIDECAR_NAME).read_text(encoding="utf-8")
    assert secret not in sidecar  # raw credential never persisted
    assert "[REDACTED-PASSWORD]" in sidecar
