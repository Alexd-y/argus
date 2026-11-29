"""Dastardly (free Burp, PortSwigger) JUnit-XML parser (§A3).

Dastardly emits a JUnit report: one <testcase> per issue-at-URL; a <failure>
child means an issue was found. An issue whose detail carries a request/response
pair (reproducible evidence) → CONFIRMED, otherwise SUSPECTED. Fail-soft on
empty/garbage. A testcase with no <failure> is a passed check (not a finding).
"""
from __future__ import annotations

from pathlib import Path

from src.pipeline.contracts.finding_dto import ConfidenceLevel, FindingCategory
from src.sandbox.parsers.dastardly_parser import parse_dastardly_junit

_XML = """<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Dastardly" tests="3" failures="2">
    <testcase name="Cross-site scripting (reflected)" classname="https://t.example/search">
      <failure message="High: Cross-site scripting (reflected)">
        Issue detail.
        Request: GET /search?q=&lt;script&gt;alert(1)&lt;/script&gt; HTTP/1.1
        Response: HTTP/1.1 200 OK ... reflected &lt;script&gt;alert(1)&lt;/script&gt;
      </failure>
    </testcase>
    <testcase name="TLS certificate advisory" classname="https://t.example">
      <failure message="Low: TLS advisory">Advisory only, no request/response.</failure>
    </testcase>
    <testcase name="Passed check" classname="https://t.example/ok"/>
  </testsuite>
</testsuites>
"""


def _write(tmp_path: Path, xml: str) -> Path:
    (tmp_path / "dastardly-report.xml").write_text(xml, encoding="utf-8")
    return tmp_path


def test_reflected_xss_with_reqresp_is_confirmed(tmp_path: Path) -> None:
    findings = parse_dastardly_junit(b"", b"", _write(tmp_path, _XML), "dastardly")
    xss = [f for f in findings if f.category is FindingCategory.XSS]
    assert len(xss) == 1
    assert xss[0].confidence is ConfidenceLevel.CONFIRMED


def test_advisory_without_reqresp_is_suspected(tmp_path: Path) -> None:
    findings = parse_dastardly_junit(b"", b"", _write(tmp_path, _XML), "dastardly")
    advisory = [f for f in findings if f.category is not FindingCategory.XSS]
    assert advisory
    assert all(f.confidence is ConfidenceLevel.SUSPECTED for f in advisory)


_PROSE_PROTOCOL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Dastardly" tests="1" failures="1">
    <testcase name="Information disclosure" classname="https://t.example">
      <failure message="Info: minor disclosure">
        The application is served over HTTP/1.1 and leaks a version banner. No
        reproducible request/response exchange was captured for this advisory.
      </failure>
    </testcase>
  </testsuite>
</testsuites>
"""


def test_prose_mentioning_protocol_is_not_confirmed(tmp_path: Path) -> None:
    # A bare mention of "HTTP/1.1" in prose must NOT be marked CONFIRMED — only a
    # real labelled Request:/Response: exchange counts as reproducible evidence.
    findings = parse_dastardly_junit(b"", b"", _write(tmp_path, _PROSE_PROTOCOL_XML), "dastardly")
    assert len(findings) == 1
    assert findings[0].confidence is ConfidenceLevel.SUSPECTED


def test_passed_check_is_not_a_finding(tmp_path: Path) -> None:
    findings = parse_dastardly_junit(b"", b"", _write(tmp_path, _XML), "dastardly")
    # 3 testcases, one has no <failure> → 2 findings.
    assert len(findings) == 2


def test_empty_returns_empty(tmp_path: Path) -> None:
    assert parse_dastardly_junit(b"", b"", tmp_path, "dastardly") == []


def test_garbage_returns_empty(tmp_path: Path) -> None:
    assert parse_dastardly_junit(b"<not valid xml", b"", tmp_path, "dastardly") == []
