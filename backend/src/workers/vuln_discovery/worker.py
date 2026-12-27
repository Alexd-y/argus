"""Contextual Vulnerability Discovery worker v1 — repo-aware semantic SAST via WhiteRabbitNeo.

Finds: authz bypass, injection families, SSRF, path traversal, insecure deserialization,
race conditions, insecure crypto, secret exposure, logic flaws.

Works on full repo AND per-PR diff. Uses code property graph for context — not rule-only.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from src.analysis.cpg import CodePropertyGraph, NodeType

logger = logging.getLogger(__name__)


@dataclass
class VulnFinding:
    id: str = ""
    title: str = ""
    severity: str = ""  # critical | high | medium | low | info
    cwe: str = ""
    cvss: float | None = None
    description: str = ""
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    code_snippet: str = ""
    confidence: str = ""  # confirmed | likely | possible | advisory
    exploitability: str = ""  # high | medium | low | unknown
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    owasp_category: str = ""


@dataclass
class VulnDiscoveryResult:
    findings: list[VulnFinding] = field(default_factory=list)
    total_files_scanned: int = 0
    scan_duration_seconds: float = 0.0


def _prompt_vuln_discovery(
    cpg: CodePropertyGraph,
    threat_model: dict[str, Any],
    target_name: str,
    mode: str = "full_repo",
) -> str:
    """Build WRB prompt for semantic vulnerability discovery."""
    entry_points = [n for n in cpg.nodes if n.node_type == NodeType.ENTRY_POINT]
    sinks = [n for n in cpg.nodes if n.node_type == NodeType.SENSITIVE_SINK]
    functions = [n for n in cpg.nodes if n.node_type in (NodeType.FUNCTION, NodeType.METHOD)]
    files = list({n.file_path for n in cpg.nodes if n.file_path})

    ep_summary = "\n".join(
        f"  - {n.name} @ {n.file_path}:{n.line_start}" for n in entry_points[:30]
    )
    sink_summary = "\n".join(f"  - {n.name} @ {n.file_path}:{n.line_start}" for n in sinks[:30])
    fn_summary = "\n".join(f"  - {n.name} @ {n.file_path}:{n.line_start}" for n in functions[:50])

    return f"""Perform contextual vulnerability discovery for: {target_name}

=== MODE ===
{mode}

=== FILES ANALYSED ===
{", ".join(files[:100]) or "none"}

=== ENTRY POINTS (user input, uploads, auth flows) ===
{ep_summary or "none detected"}

=== SENSITIVE SINKS (DB queries, file ops, exec calls, …) ===
{sink_summary or "none detected"}

=== FUNCTIONS / METHODS ===
{fn_summary or "none detected"}

=== KNOWN THREAT MODEL ===
{json.dumps(threat_model, indent=2, default=str)[:4000] if threat_model else "No threat model available"}

=== TASK ===
Find concrete security vulnerabilities by tracing paths from entry points to sensitive sinks.
For each finding provide:

1. title — concise description
2. severity — critical | high | medium | low | info
3. cwe — CWE identifier when applicable
4. cvss — estimated CVSS v3.1 score
5. description — what makes this exploitable, attack vector, preconditions
6. file_path + line_start — exact location in code
7. code_snippet — the relevant code (1-3 lines)
8. confidence — how certain you are: confirmed | likely | possible | advisory
9. exploitability — high | medium | low | unknown
10. remediation — concrete fix suggestion
11. owasp_category — OWASP Top 10 2021 mapping

Look for: authz bypass, SQL/NoSQL/Command injection, XSS, SSRF, path traversal, LFI/RFI,
insecure deserialization, race conditions, insecure crypto (weak ciphers, hardcoded keys),
secret exposure in code, logic flaws in auth flows.

Respond ONLY with valid JSON array. No markdown, no explanations."""
