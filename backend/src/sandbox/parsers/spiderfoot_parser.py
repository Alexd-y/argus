"""Parser for SpiderFoot ``-o json`` OSINT output (§A4).

SpiderFoot emits a JSON array of event objects (``type``, ``data``, ``module``,
``source``). Only *security-relevant* event types become findings — pure
infrastructure facts (INTERNET_NAME, IP_ADDRESS, …) are recon data, not
findings, and are skipped here. Every emitted finding's confidence is **hard
capped at SUSPECTED** (passive OSINT is never proof); the downstream Midgard
projection excludes SpiderFoot-sourced findings. Fail-soft on empty/garbage.
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Final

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
from src.sandbox.parsers._text_base import REDACTED_PASSWORD_MARKER

_logger = logging.getLogger(__name__)

EVIDENCE_SIDECAR_NAME: Final[str] = "spiderfoot_findings.jsonl"
_CANONICAL_FILENAME: Final[str] = "spiderfoot.json"
_MAX_BYTES: Final[int] = 16_000_000
_MAX_FINDINGS: Final[int] = 5_000
_MAX_DATA_PREVIEW: Final[int] = 400

# Security-relevant event-type prefixes → (category, cwe). Anything that does not
# match a prefix is an OSINT fact (host/IP/subdomain) and is skipped.
_SECURITY_PREFIXES: Final[tuple[tuple[str, FindingCategory, tuple[int, ...]], ...]] = (
    ("VULNERABILITY", FindingCategory.OTHER, (200,)),
    ("EMAILADDR_COMPROMISED", FindingCategory.SECRET_LEAK, (200,)),
    ("ACCOUNT_EXTERNAL_OWNED_COMPROMISED", FindingCategory.SECRET_LEAK, (200,)),
    ("PASSWORD_COMPROMISED", FindingCategory.SECRET_LEAK, (522,)),
    ("HASH_COMPROMISED", FindingCategory.SECRET_LEAK, (916,)),
    ("LEAKSITE", FindingCategory.SECRET_LEAK, (200,)),
    ("DATA_LEAK", FindingCategory.SECRET_LEAK, (200,)),
    ("DARKNET", FindingCategory.INFO, (200,)),
    ("MALICIOUS", FindingCategory.INFO, (506,)),
    ("BLACKLISTED", FindingCategory.INFO, (506,)),
    ("DEFACED", FindingCategory.INFO, (200,)),
)


def parse_spiderfoot_json(
    stdout: bytes,
    stderr: bytes,
    artifacts_dir: Path,
    tool_id: str,
) -> list[FindingDTO]:
    """Translate SpiderFoot JSON into SUSPECTED-capped FindingDTOs (fail-soft)."""
    del stderr
    events = _load_events(stdout, artifacts_dir)
    if not events:
        return []

    seen: set[tuple[str, str]] = set()
    findings: list[FindingDTO] = []
    evidence: list[str] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        etype = str(event.get("type") or event.get("event_type") or "").strip().upper()
        if not etype:
            continue
        mapping = _match_type(etype)
        if mapping is None:
            continue  # OSINT fact, not a finding
        category, cwes = mapping
        data = str(event.get("data") or "").strip()
        key = (etype, data)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            make_finding_dto(
                category=category,
                cwe=list(cwes),
                cvss_v3_vector=SENTINEL_CVSS_VECTOR,
                confidence=ConfidenceLevel.SUSPECTED,  # hard cap — passive OSINT
            )
        )
        # Leak/credential events may carry the raw secret in ``data`` — never
        # persist it. Store a redaction marker + a correlation fingerprint.
        if category is FindingCategory.SECRET_LEAK and data:
            data_field: str | None = REDACTED_PASSWORD_MARKER
            data_fingerprint: str | None = hashlib.sha256(
                data.encode("utf-8", "replace")
            ).hexdigest()[:12]
        else:
            data_field = data[:_MAX_DATA_PREVIEW] or None
            data_fingerprint = None
        evidence.append(
            json.dumps(
                {
                    "tool_id": tool_id,
                    "type": etype,
                    "data": data_field,
                    "data_fingerprint": data_fingerprint,
                    "module": event.get("module"),
                    "source": event.get("source"),
                    "confidence": "suspected",
                    "evidence_tier_cap": "suspected",
                    "midgard_excluded": True,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
        )
        if len(findings) >= _MAX_FINDINGS:
            _logger.warning(
                "spiderfoot_parser.cap_reached",
                extra={"event": "spiderfoot_parser_cap_reached", "tool_id": tool_id},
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


def _match_type(etype: str) -> tuple[FindingCategory, tuple[int, ...]] | None:
    for prefix, category, cwes in _SECURITY_PREFIXES:
        if etype.startswith(prefix):
            return category, cwes
    return None


def _load_events(stdout: bytes, artifacts_dir: Path) -> list[Any]:
    raw: bytes | None = None
    canonical = artifacts_dir / _CANONICAL_FILENAME
    if canonical.is_file():
        try:
            data = canonical.read_bytes()
        except OSError:
            data = b""
        if data.strip():
            raw = data
    if raw is None and stdout and stdout.strip():
        raw = stdout
    if raw is None:
        return []
    try:
        parsed = json.loads(raw[:_MAX_BYTES].decode("utf-8", "replace"))
    except (json.JSONDecodeError, ValueError):
        return []
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        for key in ("events", "data", "results"):
            value = parsed.get(key)
            if isinstance(value, list):
                return value
    return []


__all__ = ["EVIDENCE_SIDECAR_NAME", "parse_spiderfoot_json"]
