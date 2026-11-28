"""Sherlock username-OSINT adapter — S6a (World-B VA-style functions).

sherlock-project/sherlock (MIT): searches 400+ sites for a username/handle.
Feeds recon + Dark Web Monitoring. Per the DWM gating, every hit is capped at
``EvidenceTier.SUSPECTED`` (a mention is not a confirmation) and never surfaces
in the free Midgard tier.

World-B contract (three pure module-level functions), all argv as a list routed
through ``sandbox_tool_runner`` by the caller — no shell string. Gated by
``settings.osint_sherlock_enabled``.
"""

from __future__ import annotations

import re
from typing import Any

from src.pipeline.contracts.finding_dto import EvidenceTier
from src.recon.schemas.base import FindingType

#: DWM gate: an OSINT mention never exceeds SUSPECTED.
_EVIDENCE_TIER_CAP = EvidenceTier.SUSPECTED

# Must NOT start with '-' (would be parsed as a CLI flag — argument injection).
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
# sherlock --print-found prints: "[+] SiteName: https://site/username"
_FOUND_RE = re.compile(r"^\s*\[\+\]\s*([^:]+):\s*(https?://\S+)\s*$")


def build_sherlock_va_argv(
    username: str,
    *,
    timeout_sec: int = 10,
    sites: list[str] | None = None,
) -> list[str]:
    """Build the argv for ``sherlock`` (list form, print-found only)."""
    uname = (username or "").strip()
    if not _USERNAME_RE.match(uname):
        raise ValueError(f"invalid sherlock username: {username!r}")
    argv = ["sherlock", "--print-found", "--no-color", "--timeout", str(int(timeout_sec))]
    for site in sites or []:
        s = site.strip()
        if s and _USERNAME_RE.match(s.replace(" ", "")):
            argv.extend(["--site", s])
    # '--' stops option parsing so the username can never be read as a flag
    # (defence-in-depth alongside the leading-'-' rejection above).
    argv.extend(["--", uname])
    return argv


def parse_sherlock_stdout(stdout: str) -> list[dict[str, Any]]:
    """Parse sherlock ``--print-found`` output into raw {site, url} rows."""
    rows: list[dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        m = _FOUND_RE.match(line)
        if m:
            rows.append({"site": m.group(1).strip(), "url": m.group(2).strip()})
    return rows


def normalize_sherlock_findings(
    raw: list[dict[str, Any]],
    *,
    username: str,
) -> list[dict[str, Any]]:
    """Normalize raw hits into intel rows (OSINT_ENTRY, SUSPECTED-capped)."""
    uname = (username or "").strip()
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        site = str(item.get("site") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        out.append(
            {
                "finding_type": FindingType.OSINT_ENTRY,
                "value": url,
                "data": {
                    "type": "sherlock_username",
                    "username": uname,
                    "site": site,
                    "url": url,
                },
                "source_tool": "sherlock",
                "confidence": 0.5,
                # Hard cap: OSINT mention is never above SUSPECTED, and never Midgard-visible.
                "evidence_tier": int(_EVIDENCE_TIER_CAP),
                "midgard_visible": False,
            }
        )
    return out
