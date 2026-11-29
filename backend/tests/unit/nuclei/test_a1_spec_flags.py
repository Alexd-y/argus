"""A1 Nuclei spec-completion flags (PROMPT-selfhosted-stack Part I §A1).

Adds -redact / -omit-raw / -tags / -jsonl-export / -sarif-export to the single
NucleiProfileCompiler. All additive and backward-compatible: with the historical
call shape no new flag appears.
"""
from __future__ import annotations

from src.execution_mode.mode import ExecutionMode
from src.nuclei.profile_compiler import NucleiProfileCompiler
from src.nuclei.schemas import ScanProfile

_TARGET = "https://example.com/page?x=1"


def test_compiler_emits_redact_from_profile() -> None:
    argv = NucleiProfileCompiler.compile("vuln_default", ExecutionMode.PRODUCTION, _TARGET)
    assert "-redact" in argv
    csv = argv[argv.index("-redact") + 1]
    assert "authorization" in csv.lower() and "cookie" in csv.lower()


def test_compiler_omit_raw_when_store_raw_false() -> None:
    profile = ScanProfile(id="hygiene", store_raw=False)
    argv = NucleiProfileCompiler.compile(profile, ExecutionMode.PRODUCTION, _TARGET)
    # Canonical boolean form (goflags may reject the `=true` value-form).
    assert "-omit-raw" in argv
    assert "-omit-raw=true" not in argv


def test_compiler_keeps_raw_when_store_raw_set() -> None:
    # findings_only / all → raw kept for evidence (CONFIRMED tiering needs req/resp).
    argv = NucleiProfileCompiler.compile("vuln_default", ExecutionMode.PRODUCTION, _TARGET)
    assert "-omit-raw" not in argv


def test_compiler_tags_param_emits_tags_csv() -> None:
    argv = NucleiProfileCompiler.compile(
        "vuln_default",
        ExecutionMode.PRODUCTION,
        _TARGET,
        tags=["tech", "exposure", "misconfiguration"],
    )
    assert argv[argv.index("-tags") + 1] == "tech,exposure,misconfiguration"


def test_compiler_export_flags_with_output_dir() -> None:
    argv = NucleiProfileCompiler.compile(
        "vuln_default", ExecutionMode.PRODUCTION, _TARGET, output_dir="/out"
    )
    assert "-jsonl-export" in argv and "/out/nuclei.jsonl" in argv
    assert "-sarif-export" in argv and "/out/nuclei.sarif" in argv


def test_compiler_no_export_without_output_dir() -> None:
    argv = NucleiProfileCompiler.compile("vuln_default", ExecutionMode.PRODUCTION, _TARGET)
    assert "-jsonl-export" not in argv and "-sarif-export" not in argv


def test_compiler_no_tags_by_default() -> None:
    argv = NucleiProfileCompiler.compile("vuln_default", ExecutionMode.PRODUCTION, _TARGET)
    assert "-tags" not in argv
