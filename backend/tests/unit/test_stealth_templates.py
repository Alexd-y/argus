"""§10 stealth knowledge base tests — pure template knowledge + render validation."""

from __future__ import annotations

from src.recon.exploitation.stealth_templates import (
    inmemory_payloads,
    lolbins_for,
    ppid_chains,
    render_lolbin,
    stealth_technique_context,
)


def test_lolbins_windows_set_complete():
    ids = {t.technique_id for t in lolbins_for("windows")}
    # §10 L198 verbatim list must be covered.
    assert {
        "certutil-urlcache",
        "bitsadmin-transfer",
        "mshta-remote",
        "powershell-enc",
        "rundll32-url",
        "regsvr32-sct",
        "curl-exe",
        "powershell-iwr",
        "python-urlretrieve",
    } <= ids


def test_lolbins_platform_filter():
    win = {t.technique_id for t in lolbins_for("windows")}
    lin = {t.technique_id for t in lolbins_for("linux")}
    assert "linux-curl" in lin and "certutil-urlcache" not in lin
    assert "certutil-urlcache" in win and "linux-curl" not in win


def test_render_lolbin_validates_placeholders():
    ok = render_lolbin("certutil-urlcache", url="http://x/a.exe", out="C:/temp/a.exe")
    assert ok is not None and "http://x/a.exe" in ok and "C:/temp/a.exe" in ok
    # Missing placeholder → None (never renders half-substituted).
    assert render_lolbin("certutil-urlcache", url="http://x/a.exe") is None
    # Extra placeholder → None.
    assert render_lolbin("linux-curl", url="http://x", out="o", b64="junk") is None
    assert render_lolbin("no-such-technique", url="x", out="y") is None


def test_ppid_chains_include_winword():
    chains = {c.chain_id: c for c in ppid_chains()}
    assert "winword-powershell-cmd" in chains
    w = chains["winword-powershell-cmd"]
    assert w.parent == "winword.exe"
    assert w.chain == ("powershell.exe", "cmd.exe")


def test_inmemory_payloads_stageless_and_dll():
    win = {p.payload_id: p for p in inmemory_payloads("windows")}
    assert "win-stageless-tcp" in win
    assert win["win-stageless-tcp"].fmt == "exe"
    assert win["win-reflective-dll"].fmt == "dll"
    assert all(p.payload.startswith("windows/") for p in win.values())
    # No windows entries leak into linux.
    assert all(p.payload.startswith("linux/") for p in inmemory_payloads("linux"))


def test_technique_context_for_llm():
    ctx = stealth_technique_context("windows")
    assert "T1105" in ctx and "certutil" in ctx and "in-memory" in ctx
    assert len(ctx) <= 4000
