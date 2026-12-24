"""WAF-aware payload bypass planning (plan §8.2, W3).

Pure module: WAF brand normalization, per-brand bypass transformation
profiles, block detection from sandbox tool output, and verification-variant
selection for the bypass-hypothesis loop ("зафиксировано, какое правило режет
(статус/тело блокировки) → parsing-hypothesis → верификационный вариант").

No I/O, no clock reads, deterministic given inputs — same contract as
:mod:`src.payloads.mutations`. Transformation names reference
:data:`~src.payloads.mutations.MUTATION_NAMES`; profiles are code-owned, so
the signed payload catalog is never modified by this module.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from src.payloads.mutations import MutationContext, get_mutation

# ---------------------------------------------------------------------------
# Brand normalization
# ---------------------------------------------------------------------------

_WAF_BRAND_ALIASES: Final[Mapping[str, str]] = {
    "mod_security": "mod_security",
    "modsecurity": "mod_security",
    "apache_mod_security": "mod_security",
    "cloudflare": "cloudflare",
    "aws_waf": "aws_waf",
    "awswaf": "aws_waf",
    "akamai": "akamai",
    "f5_bigip": "f5_bigip",
    "f5_big_ip": "f5_bigip",
    "bigip": "f5_bigip",
    "big_ip": "f5_bigip",
    "nginx": "nginx",
    "sucuri": "sucuri",
    "imperva": "imperva",
    "incapsula": "imperva",
    "fortiweb": "fortiweb",
    "barracuda": "barracuda",
    "radware": "radware",
    "wordfence": "wordfence",
}

#: Fallback profile used when a WAF is detected but its brand is unknown.
GENERIC_WAF_BRAND: Final[str] = "generic"


def normalize_waf_brand(raw: str | None) -> str | None:
    """Canonicalize a raw WAF fingerprint string.

    Returns ``None`` for absent input, the canonical brand slug for known
    aliases (including versioned strings like ``cloudflare_4_5``), or
    :data:`GENERIC_WAF_BRAND` when a WAF name was present but unrecognized.
    """
    if not raw or not str(raw).strip():
        return None
    key = re.sub(r"[^a-z0-9]+", "_", str(raw).strip().lower()).strip("_")
    if not key:
        return None
    if key in _WAF_BRAND_ALIASES:
        return _WAF_BRAND_ALIASES[key]
    for alias, canonical in _WAF_BRAND_ALIASES.items():
        if key.startswith(alias + "_") or key.startswith(alias):
            return canonical
    return GENERIC_WAF_BRAND


# ---------------------------------------------------------------------------
# Bypass profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WafBypassProfile:
    """Transformation profile for one WAF brand.

    ``mutations`` names must exist in
    :data:`~src.payloads.mutations.MUTATION_NAMES`; ``request_hints`` are
    adapter-consumable request-level transformations (content-type switch,
    chunked/TE, HTTP/2 downgrade, HPP) carried as strings so they survive
    JSON serialization at every hop.
    """

    mutations: tuple[str, ...]
    request_hints: Mapping[str, str]


_WAF_BYPASS_PROFILES: Final[Mapping[str, WafBypassProfile]] = {
    "mod_security": WafBypassProfile(
        mutations=("case_flip", "comment_injection", "double_url_encode"),
        request_hints={"content_type": "application/x-www-form-urlencoded"},
    ),
    "cloudflare": WafBypassProfile(
        mutations=("case_flip", "unicode_homoglyph", "double_url_encode"),
        request_hints={"chunked": "true", "http2_downgrade": "true"},
    ),
    "aws_waf": WafBypassProfile(
        mutations=("case_flip", "whitespace_alt"),
        request_hints={"hpp": "true"},
    ),
    "f5_bigip": WafBypassProfile(
        mutations=("case_flip", "comment_injection"),
        request_hints={},
    ),
    GENERIC_WAF_BRAND: WafBypassProfile(
        mutations=("case_flip", "comment_injection", "double_url_encode", "ifs_replace"),
        request_hints={},
    ),
}

#: Hard cap on bypass variants produced for one payload (loop budget guard).
MAX_BYPASS_VARIANTS: Final[int] = 4


def get_waf_bypass_profile(brand: str | None) -> WafBypassProfile:
    """Return the profile for ``brand`` (normalized); generic when unknown."""
    canonical = normalize_waf_brand(brand)
    if canonical is None:
        return _WAF_BYPASS_PROFILES[GENERIC_WAF_BRAND]
    return _WAF_BYPASS_PROFILES.get(canonical, _WAF_BYPASS_PROFILES[GENERIC_WAF_BRAND])


def plan_bypass_payloads(
    payload: str,
    brand: str | None,
    ctx: MutationContext,
) -> list[str]:
    """Apply the brand profile's mutations to ``payload``.

    Deterministic, deduplicated, capped at :data:`MAX_BYPASS_VARIANTS`.
    Variants identical to the input payload are dropped.
    """
    if not payload:
        return []
    profile = get_waf_bypass_profile(brand)
    out: list[str] = []
    for name in profile.mutations:
        if len(out) >= MAX_BYPASS_VARIANTS:
            break
        variant = get_mutation(name)(payload, ctx)
        if variant and variant != payload and variant not in out:
            out.append(variant)
    return out


# ---------------------------------------------------------------------------
# Block detection (bypass-hypothesis input)
# ---------------------------------------------------------------------------

_BLOCK_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"\bHTTP/[\d.]+\s+403\b|\b403 Forbidden\b", re.I), "status_403"),
    (re.compile(r"\b406\b|not acceptable", re.I), "status_406"),
    (re.compile(r"\b542\b", re.I), "status_542"),
    (
        re.compile(
            r"access denied|blocked by|web application firewall|mod_security|"
            r"request rejected|center of attention|firewall|forbidden",
            re.I,
        ),
        "body_denied",
    ),
)


def detect_block(stdout: str | None, stderr: str | None) -> str | None:
    """Return a block hypothesis string, or ``None`` when no block signal.

    Scans tool output text only — a non-zero exit code alone is NOT a block
    signal (tool errors are routine). Hypotheses are advisory: the executor
    spends at most one verification variant per blocked payload.
    """
    text = f"{stdout or ''}\n{stderr or ''}"
    if not text.strip():
        return None
    for pattern, hypothesis in _BLOCK_PATTERNS:
        if pattern.search(text):
            return hypothesis
    return None


def verification_variant_for(
    payload: str,
    brand: str | None,
    tried: Sequence[str],
    ctx: MutationContext,
) -> str | None:
    """First not-yet-tried bypass variant for a blocked payload.

    ``tried`` holds every payload already executed for this finding, so the
    loop cannot re-fire a variant the WAF (or the target) already rejected.
    Returns ``None`` when the profile is exhausted.
    """
    tried_set = set(tried)
    for variant in plan_bypass_payloads(payload, brand, ctx):
        if variant not in tried_set:
            return variant
    return None


__all__ = [
    "GENERIC_WAF_BRAND",
    "MAX_BYPASS_VARIANTS",
    "WafBypassProfile",
    "detect_block",
    "get_waf_bypass_profile",
    "normalize_waf_brand",
    "plan_bypass_payloads",
    "verification_variant_for",
]
