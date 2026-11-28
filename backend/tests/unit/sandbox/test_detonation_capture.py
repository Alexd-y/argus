"""S8 — detonation traffic-capture argv builder tests (offline)."""

from __future__ import annotations

import pytest

from src.sandbox.detonation_capture import CaptureEngine, build_capture_argv


def test_tcpdump_argv_is_list():
    argv = build_capture_argv(interface="eth0", out_pcap="/out/detonation.pcap")
    assert argv[0] == "tcpdump"
    assert "-i" in argv and argv[argv.index("-i") + 1] == "eth0"
    assert "-w" in argv and argv[argv.index("-w") + 1] == "/out/detonation.pcap"


def test_sniffnet_engine_separate_process():
    argv = build_capture_argv(
        engine=CaptureEngine.SNIFFNET, interface="eth0",
        out_pcap="/out/run1.pcap", max_packets=1000,
    )
    assert argv[0] == "sniffnet"
    assert "--packet-limit" in argv


def test_rejects_interface_injection():
    with pytest.raises(ValueError):
        build_capture_argv(interface="eth0; rm -rf /")
    with pytest.raises(ValueError):
        build_capture_argv(interface="-rf")


def test_rejects_path_traversal():
    with pytest.raises(ValueError):
        build_capture_argv(out_pcap="/etc/passwd")
    with pytest.raises(ValueError):
        build_capture_argv(out_pcap="/out/../../etc/x.pcap")


def test_flags_default_on():
    from src.core.config import settings

    assert settings.obs_sniffnet_enabled is True
    assert settings.hardening_shirudo_enabled is True
