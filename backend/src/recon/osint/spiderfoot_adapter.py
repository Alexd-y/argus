"""SpiderFoot OSINT argv builder (§A4).

SpiderFoot (MIT) automates passive OSINT. Safety contract:

* **Passive by default** — the ``passive`` use-case touches no target host.
  A non-passive use-case (``footprint`` / ``investigate`` / ``all``) is only
  honoured when ``external_modules=True`` (driven by
  ``settings.spiderfoot_external_modules_enabled``); otherwise it is forced
  back to ``passive``. This keeps external/active OSINT modules from reaching
  third-party hosts unless explicitly enabled and scoped (WRB-001).
* **argv list only** — no shell string; the target is strictly validated so it
  can never carry an option or a shell metacharacter.
"""
from __future__ import annotations

import re
from typing import Final

# Domain / IP / email — never a URL, never whitespace or shell metacharacters.
_SAFE_TARGET: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.@_\-:]{0,254}$")
_ALLOWED_USE_CASES: Final[frozenset[str]] = frozenset({"passive", "footprint", "investigate", "all"})


def build_spiderfoot_argv(
    target: str,
    *,
    use_case: str = "passive",
    external_modules: bool = False,
    sf_path: str = "sf.py",
) -> list[str]:
    """Return a safe SpiderFoot argv, or ``[]`` for an unsafe/empty target."""
    cleaned = (target or "").strip()
    if not _SAFE_TARGET.match(cleaned):
        return []
    resolved_use_case = (
        use_case if (external_modules and use_case in _ALLOWED_USE_CASES) else "passive"
    )
    return ["python3", sf_path, "-s", cleaned, "-u", resolved_use_case, "-o", "json"]


__all__ = ["build_spiderfoot_argv"]
