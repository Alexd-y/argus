"""Unit tests for :mod:`src.payloads.waf_bypass` (§8.2 WAF-bypass planning).

Covers brand normalization, profile registry integrity, deterministic capped
variant planning, block-hypothesis detection from tool output, and the
verification-variant selection used by the executor bypass loop.
"""

from __future__ import annotations

import pytest
from src.payloads.mutations import MUTATION_NAMES, MutationContext
from src.payloads.waf_bypass import (
    _WAF_BYPASS_PROFILES,
    GENERIC_WAF_BRAND,
    MAX_BYPASS_VARIANTS,
    detect_block,
    get_waf_bypass_profile,
    normalize_waf_brand,
    plan_bypass_payloads,
    verification_variant_for,
)


def _ctx(seed: int = 7) -> MutationContext:
    return MutationContext(seed=seed, family_id="demo", payload_index=0)


class TestNormalizeWafBrand:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Cloudflare", "cloudflare"),
            ("cloudflare", "cloudflare"),
            ("ModSecurity", "mod_security"),
            ("mod-security", "mod_security"),
            ("AWS WAF", "aws_waf"),
            ("F5 BIG-IP", "f5_bigip"),
            ("BigIP", "f5_bigip"),
            ("cloudflare_4_5", "cloudflare"),
            ("mod_security_3_0", "mod_security"),
            ("WeirdVendorWAF", GENERIC_WAF_BRAND),
            ("", None),
            ("   ", None),
            (None, None),
        ],
    )
    def test_normalize(self, raw: str | None, expected: str | None) -> None:
        assert normalize_waf_brand(raw) == expected


class TestProfiles:
    def test_every_profile_mutation_is_registered(self) -> None:
        for brand, profile in _WAF_BYPASS_PROFILES.items():
            assert set(profile.mutations) <= set(MUTATION_NAMES), brand

    def test_none_brand_gets_generic_profile(self) -> None:
        assert get_waf_bypass_profile(None) == get_waf_bypass_profile(GENERIC_WAF_BRAND)

    def test_known_brand_without_profile_falls_back_to_generic(self) -> None:
        # "nginx" is a known alias but has no dedicated bypass profile yet.
        assert get_waf_bypass_profile("nginx") == get_waf_bypass_profile(GENERIC_WAF_BRAND)

    def test_generic_profile_saturates_variant_cap(self) -> None:
        assert len(get_waf_bypass_profile(GENERIC_WAF_BRAND).mutations) == MAX_BYPASS_VARIANTS


class TestPlanBypassPayloads:
    def test_empty_payload_yields_nothing(self) -> None:
        assert plan_bypass_payloads("", "cloudflare", _ctx()) == []

    def test_deterministic(self) -> None:
        a = plan_bypass_payloads("<script>alert(1)</script>", "mod_security", _ctx(seed=3))
        b = plan_bypass_payloads("<script>alert(1)</script>", "mod_security", _ctx(seed=3))
        assert a == b

    def test_variants_are_distinct_capped_and_never_the_payload(self) -> None:
        out = plan_bypass_payloads("a b'c", None, _ctx(seed=1))
        assert 0 < len(out) <= MAX_BYPASS_VARIANTS
        assert len(set(out)) == len(out)
        assert "a b'c" not in out

    def test_deterministic_mutations_always_differ(self) -> None:
        # double_url_encode / ifs_replace are seed-independent and always
        # differ for a payload with space + quote; case_flip is PRNG-driven
        # (seed-dependent) so its output is NOT asserted here.
        planned = plan_bypass_payloads("a b'c", None, _ctx(seed=5))
        # double_url_encode applies TWO layers in one call: %20 → %2520.
        assert "a%2520b%2527c" in planned
        assert "a$IFS$9b'c" in planned


class TestDetectBlock:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("HTTP/1.1 403 Forbidden", "status_403"),
            ("HTTP/1.1 403", "status_403"),
            ("Error 406 Not Acceptable", "status_406"),
            ("HTTP/1.1 542", "status_542"),
            ("Access denied", "body_denied"),
            ("blocked by web application firewall", "body_denied"),
            ("<html>hello world</html>", None),
            ("", None),
            (None, None),
            ("   \n  ", None),
        ],
    )
    def test_detect(self, text: str | None, expected: str | None) -> None:
        assert detect_block(text, None) == expected

    def test_stderr_is_scanned_too(self) -> None:
        assert detect_block("", "mod_security: request rejected") == "body_denied"

    def test_first_matching_pattern_wins(self) -> None:
        # The 403 status hypothesis wins over the body keyword "forbidden".
        assert detect_block("403 Forbidden", None) == "status_403"


class TestVerificationVariantFor:
    def test_returns_first_untried_variant(self) -> None:
        ctx = _ctx(seed=5)
        planned = plan_bypass_payloads("a b'c", None, ctx)
        assert len(planned) >= 2  # case_flip + at least one other differ
        assert verification_variant_for("a b'c", None, [], ctx) == planned[0]
        assert verification_variant_for("a b'c", None, [planned[0]], ctx) == planned[1]

    def test_exhausted_returns_none(self) -> None:
        ctx = _ctx(seed=5)
        planned = plan_bypass_payloads("a b'c", None, ctx)
        assert verification_variant_for("a b'c", None, list(planned), ctx) is None

    def test_never_returns_payload_itself(self) -> None:
        variant = verification_variant_for("abc", "cloudflare", [], _ctx(seed=1))
        assert variant is not None
        assert variant != "abc"
