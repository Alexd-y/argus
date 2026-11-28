"""Detonation-zone traffic capture — S8b.

Builds the argv (list form, never a shell string) for capturing network evidence
during an exploit detonation run. Default engine is ``tcpdump`` (ubiquitous on
servers); ``sniffnet`` (GyulyVGC/sniffnet, MIT OR Apache-2.0 — NOT GPL-3.0 as the
prompt states) is an optional alternative run as a **separate process**.

# clean-room reimpl, concept from GyulyVGC/sniffnet (MIT OR Apache-2.0)

Gated by ``settings.obs_sniffnet_enabled``. Pure + fail-closed on bad input so it
is unit-testable and cannot be used to smuggle shell metacharacters.
"""

from __future__ import annotations

import re
from enum import StrEnum

# Must NOT start with '-' (would be parsed as a flag — argument injection).
_IFACE_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$")
# A sandbox-pinned output path under /out (mirrors the {out_dir} placeholder rule).
_OUT_PATH_RE = re.compile(r"^/out/[A-Za-z0-9._/-]{1,200}\.pcap$")


class CaptureEngine(StrEnum):
    TCPDUMP = "tcpdump"
    SNIFFNET = "sniffnet"


def build_capture_argv(
    *,
    engine: CaptureEngine = CaptureEngine.TCPDUMP,
    interface: str = "eth0",
    out_pcap: str = "/out/detonation.pcap",
    snaplen: int = 65535,
    max_packets: int | None = None,
) -> list[str]:
    """Build the capture argv for the detonation zone (validated, list form).

    Raises ``ValueError`` on an invalid interface or output path (defence against
    argument/path injection).
    """
    iface = (interface or "").strip()
    if not _IFACE_RE.match(iface):
        raise ValueError(f"invalid capture interface: {interface!r}")
    out = (out_pcap or "").strip()
    if not _OUT_PATH_RE.match(out) or ".." in out:
        raise ValueError(f"invalid pcap output path: {out_pcap!r}")

    if engine is CaptureEngine.SNIFFNET:
        # sniffnet runs as a separate observer process; it writes its own pcap.
        argv = ["sniffnet", "--adapter", iface, "--output", out]
        if max_packets is not None:
            argv.extend(["--packet-limit", str(int(max_packets))])
        return argv

    # tcpdump default.
    argv = ["tcpdump", "-i", iface, "-w", out, "-n", "-s", str(int(snaplen))]
    if max_packets is not None:
        argv.extend(["-c", str(int(max_packets))])
    return argv
