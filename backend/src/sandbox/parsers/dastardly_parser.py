"""Parser for Dastardly (free Burp CI scanner, PortSwigger) JUnit XML (§A3).

Dastardly runs a lightweight active Burp scan in CI and emits a JUnit report:
one ``<testcase>`` per issue-at-URL. A ``<failure>`` child means an issue was
found; a testcase with no ``<failure>`` is a passed check. An issue whose detail
carries a reproducible request/response pair → CONFIRMED, otherwise SUSPECTED
(ARGUS provability discipline — no blanket CONFIRMED from an active scanner).

XML is parsed with :mod:`defusedxml` (XXE / billion-laughs safe). Empty or
malformed input degrades to ``[]`` (fail-soft) — the worker keeps running.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Final

from defusedxml import ElementTree as DefusedET  # type: ignore[import-untyped]
from defusedxml.common import DefusedXmlException  # type: ignore[import-untyped]

from src.pipeline.contracts.finding_dto import (
    ConfidenceLevel,
    FindingCategory,
    FindingDTO,
)
from src.sandbox.parsers._base import (
    SENTINEL_CVSS_VECTOR,
    make_finding_dto,
)
from src.sandbox.parsers._jsonl_base import persist_jsonl_sidecar

_logger = logging.getLogger(__name__)

EVIDENCE_SIDECAR_NAME: Final[str] = "dastardly_findings.jsonl"
_CANONICAL_FILENAME: Final[str] = "dastardly-report.xml"
_MAX_BYTES: Final[int] = 8_000_000
_MAX_FINDINGS: Final[int] = 5_000
_MAX_DETAIL_PREVIEW: Final[int] = 400

# Burp issue title → ARGUS category + default CWE.
_KEYWORD_CATEGORY: Final[tuple[tuple[str, FindingCategory, tuple[int, ...]], ...]] = (
    ("sql injection", FindingCategory.SQLI, (89,)),
    ("cross-site scripting", FindingCategory.XSS, (79,)),
    ("xss", FindingCategory.XSS, (79,)),
    ("server-side template", FindingCategory.SSTI, (1336,)),
    ("server-side request forgery", FindingCategory.SSRF, (918,)),
    ("ssrf", FindingCategory.SSRF, (918,)),
    ("xml external entity", FindingCategory.XXE, (611,)),
    ("os command injection", FindingCategory.CMDI, (78,)),
    ("open redirect", FindingCategory.OPEN_REDIRECT, (601,)),
    ("cross-site request forgery", FindingCategory.CSRF, (352,)),
    ("csrf", FindingCategory.CSRF, (352,)),
    ("cleartext", FindingCategory.CRYPTO, (319,)),
    ("tls", FindingCategory.CRYPTO, (326,)),
    ("certificate", FindingCategory.CRYPTO, (295,)),
    ("information disclosure", FindingCategory.INFO, (200,)),
)
_DEFAULT_CATEGORY: Final[FindingCategory] = FindingCategory.MISCONFIG
_DEFAULT_CWE: Final[tuple[int, ...]] = (16,)

# A reproducible exchange requires BOTH a labelled request AND response block —
# a bare protocol mention ("served over HTTP/1.1") in prose must not qualify, or
# advisory findings would be falsely elevated to CONFIRMED.
_REQUEST_MARKER: Final[str] = "request:"
_RESPONSE_MARKER: Final[str] = "response:"


def parse_dastardly_junit(
    stdout: bytes,
    stderr: bytes,
    artifacts_dir: Path,
    tool_id: str,
) -> list[FindingDTO]:
    """Translate a Dastardly JUnit report into FindingDTOs (fail-soft)."""
    del stderr
    raw = _load_xml_bytes(stdout, artifacts_dir)
    if not raw:
        return []
    root = _safe_parse_xml(raw, tool_id=tool_id)
    if root is None:
        return []

    findings: list[FindingDTO] = []
    evidence: list[str] = []
    for testcase in root.iter("testcase"):
        failure = testcase.find("failure")
        if failure is None:
            continue  # passed check — not a finding
        title = (testcase.get("name") or _attr(failure, "message") or "Dastardly issue").strip()
        location = (testcase.get("classname") or "").strip()
        detail = _join(_attr(failure, "message"), (failure.text or "").strip())
        severity = _severity_from_message(_attr(failure, "message"))
        category, cwes = _classify(f"{title} {detail}")
        has_reqresp = _has_reqresp(detail)
        confidence = ConfidenceLevel.CONFIRMED if has_reqresp else ConfidenceLevel.SUSPECTED
        findings.append(
            make_finding_dto(
                category=category,
                cwe=list(cwes),
                cvss_v3_vector=SENTINEL_CVSS_VECTOR,
                confidence=confidence,
            )
        )
        evidence.append(
            json.dumps(
                {
                    "tool_id": tool_id,
                    "title": title,
                    "location": location or None,
                    "severity": severity,
                    "confidence": confidence.value,
                    "has_request_response": has_reqresp,
                    "detail": detail[:_MAX_DETAIL_PREVIEW] or None,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
        )
        if len(findings) >= _MAX_FINDINGS:
            _logger.warning(
                "dastardly_parser.cap_reached",
                extra={"event": "dastardly_parser_cap_reached", "tool_id": tool_id},
            )
            break

    if evidence:
        persist_jsonl_sidecar(
            artifacts_dir,
            sidecar_name=EVIDENCE_SIDECAR_NAME,
            evidence_records=evidence,
            tool_id=tool_id,
        )
    return findings


def _load_xml_bytes(stdout: bytes, artifacts_dir: Path) -> bytes:
    canonical = artifacts_dir / _CANONICAL_FILENAME
    if canonical.is_file():
        try:
            data = canonical.read_bytes()
        except OSError:
            data = b""
        if data.strip():
            return data[:_MAX_BYTES]
    if stdout and stdout.strip():
        return stdout[:_MAX_BYTES]
    return b""


def _safe_parse_xml(raw: bytes, *, tool_id: str) -> Any | None:
    try:
        return DefusedET.fromstring(raw)
    except DefusedXmlException as exc:
        _logger.warning(
            "dastardly_parser.xml_unsafe",
            extra={"event": "dastardly_parser_xml_unsafe", "tool_id": tool_id,
                   "error_type": type(exc).__name__},
        )
        return None
    except DefusedET.ParseError as exc:
        _logger.warning(
            "dastardly_parser.xml_malformed",
            extra={"event": "dastardly_parser_xml_malformed", "tool_id": tool_id,
                   "error_type": type(exc).__name__},
        )
        return None
    except (ValueError, TypeError) as exc:  # decode / unexpected shape
        _logger.warning(
            "dastardly_parser.xml_error",
            extra={"event": "dastardly_parser_xml_error", "tool_id": tool_id,
                   "error_type": type(exc).__name__},
        )
        return None


def _classify(text: str) -> tuple[FindingCategory, tuple[int, ...]]:
    lowered = text.lower()
    for keyword, category, cwes in _KEYWORD_CATEGORY:
        if keyword in lowered:
            return category, cwes
    return _DEFAULT_CATEGORY, _DEFAULT_CWE


def _has_reqresp(detail: str) -> bool:
    lowered = detail.lower()
    return _REQUEST_MARKER in lowered and _RESPONSE_MARKER in lowered


def _severity_from_message(message: str | None) -> str:
    if not message:
        return "info"
    head = message.split(":", 1)[0].strip().lower()
    return head if head in {"high", "medium", "low", "info"} else "info"


def _attr(element: Any, name: str) -> str:
    value = element.get(name)
    return value.strip() if isinstance(value, str) else ""


def _join(*parts: str) -> str:
    return " ".join(part for part in parts if part).strip()


__all__ = ["EVIDENCE_SIDECAR_NAME", "parse_dastardly_junit"]
