"""Binary Clustering — YARA/Sigma rule generation, ATT&CK mapping via WhiteRabbitNeo.

Generates: YARA rules for family detection, Sigma rules for SIEM, MITRE ATT&CK mapping.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class YARARule:
    name: str = ""
    description: str = ""
    strings: list[str] = field(default_factory=list)
    condition: str = "any of them"


@dataclass
class SigmaRule:
    title: str = ""
    id: str = ""
    description: str = ""
    status: str = "experimental"
    level: str = "medium"
    logsource: dict[str, str] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)


@dataclass
class ATTACKMapping:
    tactic: str = ""
    technique_id: str = ""
    technique: str = ""
    procedure: str = ""


async def generate_yara_rules(
    indicators: list[str],
    metadata: dict[str, Any],
) -> list[YARARule]:
    """Generate YARA rules for binary family via WRB."""
    from src.llm.facade import call_llm_unified
    from src.llm.task_router import LLMTask

    prompt = f"""Generate YARA detection rule for this malware sample.

=== INDICATORS ===
Strings: {", ".join(indicators[:30])}
File type: {metadata.get("format", "unknown")}
Capabilities: {", ".join(metadata.get("capabilities", []))}

=== OUTPUT ===
JSON: {{"name": "rule_name", "description": "...",
"strings": ["$s1 = \\"string1\\"", ...],
"condition": "any of them"}}"""

    try:
        resp = await call_llm_unified(
            "You generate YARA rules for malware detection. Output valid JSON.",
            prompt,
            task=LLMTask.EXPLOIT_GENERATION,
            phase="yara_generation",
        )
        data = json.loads(resp)
        return [YARARule(**data)]
    except Exception:
        return []
