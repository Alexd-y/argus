"""Unit tests for the wafw00f/whatwaf fingerprint parser (§8.2).

The parser is scan-data extraction, not a FindingDTO parser: unparseable
output soft-degrades to ``None`` and never produces finding noise.
"""

from __future__ import annotations

from src.recon.vulnerability_analysis.parsers.wafw00f_parser import parse_wafw00f_output


class TestParseWafw00fOutput:
    def test_wafw00f_positive_cloudflare(self) -> None:
        out = parse_wafw00f_output(
            "The site https://target.example appears to be behind a WAF: Cloudflare",
            "https://target.example",
        )
        assert out is not None
        assert out["tool"] == "wafw00f"
        assert out["target"] == "https://target.example"
        assert out["waf_detected"] is True
        assert out["waf_brand"] == "cloudflare"
        assert "Cloudflare" in out["raw_excerpt"]

    def test_whatwaf_banner_modsecurity(self) -> None:
        out = parse_wafw00f_output("[+] WAF Detected : ModSecurity", "http://t")
        assert out is not None
        assert out["waf_detected"] is True
        assert out["waf_brand"] == "mod_security"

    def test_explicit_negative(self) -> None:
        out = parse_wafw00f_output("No WAF identified", "http://t")
        assert out is not None
        assert out["waf_detected"] is False
        assert out["waf_brand"] is None

    def test_negative_not_behind_a_waf(self) -> None:
        out = parse_wafw00f_output("The site is not behind a WAF", "http://t")
        assert out is not None
        assert out["waf_detected"] is False
        assert out["waf_brand"] is None

    def test_unknown_vendor_is_generic(self) -> None:
        out = parse_wafw00f_output("appears to be behind a WAF: WeirdWall 3000", "http://t")
        assert out is not None
        assert out["waf_detected"] is True
        assert out["waf_brand"] == "generic"

    def test_versioned_brand(self) -> None:
        out = parse_wafw00f_output("behind a WAF: Cloudflare/4.5", "http://t")
        assert out is not None
        assert out["waf_brand"] == "cloudflare"

    def test_unparseable_returns_none(self) -> None:
        assert (
            parse_wafw00f_output("totally unrelated tool output\nline two", "http://t") is None
        )

    def test_empty_returns_none(self) -> None:
        assert parse_wafw00f_output("", "http://t") is None
        assert parse_wafw00f_output(None, "http://t") is None
        assert parse_wafw00f_output("   \n ", "http://t") is None

    def test_raw_excerpt_capped_but_detection_uses_full_output(self) -> None:
        out = parse_wafw00f_output("x" * 2000 + " behind a WAF: Akamai", "http://t")
        assert out is not None
        assert out["waf_brand"] == "akamai"
        assert len(out["raw_excerpt"]) <= 500
