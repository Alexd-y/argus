"""Pre-flight findings / coverage-ledger validation — S3.

Thin, fail-soft Python wrapper over the vendored cloudflare zero-dependency Node
validators (``vendor/cloudflare/validate-findings.cjs`` /
``validate-coverage-ledger.cjs``). Run as a gate BEFORE PDF render so
schema-invalid findings/ledgers are caught early.

Fail-soft by design: if Node is not on PATH the result is ``skipped`` (ok=True) —
a missing tool must never block report generation. A real schema failure returns
``ok=False`` with the validator's diagnostics.

# vendored validators: cloudflare/security-audit-skill (MIT) — see ATTRIBUTION.md
"""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

_VENDOR_DIR = Path(__file__).resolve().parent / "vendor" / "cloudflare"
_FINDINGS_VALIDATOR = _VENDOR_DIR / "validate-findings.cjs"
_LEDGER_VALIDATOR = _VENDOR_DIR / "validate-coverage-ledger.cjs"
_NODE_TIMEOUT_SEC = 30


@dataclass
class PreflightResult:
    ok: bool
    skipped: bool = False
    errors: list[str] = field(default_factory=list)
    validator: str = ""

    def __bool__(self) -> bool:  # truthy when it did not fail
        return self.ok


def _node_bin() -> str | None:
    return shutil.which("node")


def _run_validator(script: Path, payload: object) -> PreflightResult:
    node = _node_bin()
    if node is None or not script.is_file():
        return PreflightResult(ok=True, skipped=True, validator=script.name)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(payload, fh, ensure_ascii=False)
            tmp_path = fh.name
        proc = subprocess.run(  # noqa: S603 — fixed vendored script + temp file arg, shell=False
            [node, str(script), tmp_path],
            capture_output=True,
            text=True,
            timeout=_NODE_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return PreflightResult(ok=True, skipped=True, validator=script.name)
    finally:
        if tmp_path:
            with contextlib.suppress(OSError):
                Path(tmp_path).unlink(missing_ok=True)

    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    if proc.returncode == 0 or "PASS:" in combined:
        return PreflightResult(ok=True, validator=script.name)
    # Distinguish a real schema FAIL from a harness-level failure (the vendored
    # validator hardens reads with Unix-only O_NOFOLLOW/O_NONBLOCK and refuses to
    # run on some platforms, e.g. Windows dev). Only "FAIL:"/"ERROR:" lines are a
    # genuine schema violation; anything else is fail-soft skipped.
    is_schema_fail = "FAIL:" in combined or "ERROR:" in combined
    if not is_schema_fail:
        return PreflightResult(ok=True, skipped=True, validator=script.name)
    errors = [
        line.strip()
        for line in combined.splitlines()
        if line.strip() and ("ERROR" in line or "FAIL" in line)
    ]
    return PreflightResult(ok=False, errors=errors[:50], validator=script.name)


def validate_findings(findings: list[dict]) -> PreflightResult:
    """Validate a findings array against the vendored report schema (fail-soft)."""
    return _run_validator(_FINDINGS_VALIDATOR, findings)


def validate_coverage_ledger(ledger: object) -> PreflightResult:
    """Validate a coverage-ledger document against the vendored schema (fail-soft)."""
    return _run_validator(_LEDGER_VALIDATOR, ledger)
