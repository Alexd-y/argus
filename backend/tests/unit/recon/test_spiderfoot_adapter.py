"""SpiderFoot OSINT argv builder (§A4) — passive by default, external gated."""
from __future__ import annotations

from src.recon.osint.spiderfoot_adapter import build_spiderfoot_argv


def test_argv_is_passive_json_by_default() -> None:
    argv = build_spiderfoot_argv("target.example")
    assert "sf.py" in argv[1]
    assert argv[argv.index("-s") + 1] == "target.example"
    assert argv[argv.index("-u") + 1] == "passive"
    assert argv[argv.index("-o") + 1] == "json"


def test_non_passive_use_case_forced_passive_without_external_flag() -> None:
    argv = build_spiderfoot_argv("target.example", use_case="all")
    assert argv[argv.index("-u") + 1] == "passive"


def test_use_case_honoured_when_external_modules_enabled() -> None:
    argv = build_spiderfoot_argv("target.example", use_case="footprint", external_modules=True)
    assert argv[argv.index("-u") + 1] == "footprint"


def test_unsafe_target_rejected() -> None:
    assert build_spiderfoot_argv("target.example; rm -rf /") == []
    assert build_spiderfoot_argv("bad target") == []
    assert build_spiderfoot_argv("") == []
