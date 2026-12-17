"""F7.4 / REAL-MID-07 — cheap dig-only email-auth posture for every profile.

``collect_email_auth_posture`` must:
* run ONLY passive dig probes (DNSKEY / apex TXT / _dmarc TXT / DKIM selectors) —
  never subfinder, AXFR or breach lookups — so it is safe on the free quick tier;
* return an explicit per-check status derived from the probe *outcome*
  (present / signed / weak / missing / not_assessed), not inferred from titles;
* a quick scan of a domain with SPF yields ``email_auth.spf == "Present"``.
"""

from __future__ import annotations

import pytest
from src.orchestration.handlers import (
    _email_auth_display_from_posture,
    _email_auth_from_dns_findings,
)
from src.recon.dns_security.coordinator import collect_email_auth_posture

D = "example.org"


def _recording_runner(responses: dict[str, str]):
    calls: list[str] = []

    async def _run(cmd: str, use_sandbox: bool = False) -> dict:
        del use_sandbox
        calls.append(cmd)
        for needle, out in responses.items():
            if needle in cmd:
                return {"stdout": out, "success": True}
        return {"stdout": "", "success": False}

    return _run, calls


@pytest.mark.asyncio
async def test_posture_runs_only_passive_dig_probes():
    run, calls = _recording_runner({})
    await collect_email_auth_posture(D, run_cmd=run, dkim_selectors=("default",))
    joined = " ".join(calls)
    # Passive probes present.
    assert "DNSKEY" in joined
    assert f"dig {D} TXT +short" in joined
    assert f"_dmarc.{D} TXT +short" in joined
    assert "_domainkey" in joined
    # Expensive / active probes MUST NOT run on the cheap path.
    assert "subfinder" not in joined
    assert "AXFR" not in joined
    assert " NS +short" not in joined
    assert "CAA" not in joined


@pytest.mark.asyncio
async def test_clean_domain_posture_present_with_records():
    responses = {
        "DNSKEY": f"{D}. IN DNSKEY 257 3 13 abc\n{D}. IN RRSIG DNSKEY 13 2 3600 x\n",
        f"dig {D} TXT +short": "v=spf1 include:_spf.google.com -all\n",
        f"_dmarc.{D} TXT": "v=DMARC1; p=reject; rua=mailto:d@example.org\n",
        "_domainkey": "v=DKIM1; k=rsa; p=MIGfMA0\n",
    }
    run, _ = _recording_runner(responses)
    posture, findings = await collect_email_auth_posture(
        D, run_cmd=run, dkim_selectors=("default",)
    )
    assert findings == []
    assert posture["spf"]["status"] == "present"
    assert posture["spf"]["record"].startswith("v=spf1")
    assert posture["dmarc"]["status"] == "present"
    assert posture["dkim"]["status"] == "present"
    assert posture["dnssec"]["status"] == "signed"
    # The catalogue's acceptance check: SPF renders "Present" on the panel.
    display = _email_auth_display_from_posture(posture)
    assert display == {
        "dnssec": "Signed",
        "spf": "Present",
        "dmarc": "Present",
        "dkim": "Present",
    }


@pytest.mark.asyncio
async def test_missing_records_are_missing_not_unknown():
    # Every probe RAN (success True) but returned empty → genuinely absent.
    responses = {
        "DNSKEY": f"{D}. 3600 IN A 1.2.3.4\n",  # unsigned
        f"dig {D} TXT +short": "",
        f"_dmarc.{D} TXT": "",
        "_domainkey": "",
    }
    run, _ = _recording_runner(responses)
    posture, findings = await collect_email_auth_posture(
        D, run_cmd=run, dkim_selectors=("default",)
    )
    titles = " ".join(f["title"] for f in findings)
    assert "SPF record missing" in titles
    assert "DMARC record missing" in titles
    assert "DNSSEC not enabled" in titles
    assert "DKIM not detected" in titles
    display = _email_auth_display_from_posture(posture)
    assert display["spf"] == "Missing"
    assert display["dnssec"] == "Missing"
    assert "Unknown" not in display.values()


@pytest.mark.asyncio
async def test_weak_spf_is_present_but_flags_a_finding():
    responses = {
        "DNSKEY": f"{D}. IN DNSKEY 257 3 13 abc\n{D}. IN RRSIG DNSKEY 13 2 3600 x\n",
        f"dig {D} TXT +short": "v=spf1 include:_spf.google.com ~all\n",  # softfail = weak
        f"_dmarc.{D} TXT": "v=DMARC1; p=none\n",  # monitor-only = weak
        "_domainkey": "v=DKIM1; k=rsa; p=x\n",
    }
    run, _ = _recording_runner(responses)
    posture, findings = await collect_email_auth_posture(
        D, run_cmd=run, dkim_selectors=("default",)
    )
    assert posture["spf"]["status"] == "weak"
    assert posture["dmarc"]["status"] == "weak"
    # A weak-but-present record still shows "Present" on the panel; the weakness
    # is carried as a separate finding.
    display = _email_auth_display_from_posture(posture)
    assert display["spf"] == "Present"
    assert display["dmarc"] == "Present"
    assert any("SPF not enforced" in f["title"] for f in findings)


@pytest.mark.asyncio
async def test_failed_probes_render_not_assessed():
    async def _all_fail(cmd: str, use_sandbox: bool = False) -> dict:
        del cmd, use_sandbox
        return {"stdout": "", "success": False}

    posture, findings = await collect_email_auth_posture(
        D, run_cmd=_all_fail, dkim_selectors=("default",)
    )
    assert findings == []
    display = _email_auth_display_from_posture(posture)
    assert display == {
        "dnssec": "Not assessed",
        "spf": "Not assessed",
        "dmarc": "Not assessed",
        "dkim": "Not assessed",
    }


def test_display_from_posture_none_falls_back():
    # No posture collected → caller falls back to the finding-derived path.
    assert _email_auth_display_from_posture(None) is None
    assert _email_auth_display_from_posture({}) is None


def test_finding_derived_none_is_not_assessed_not_unknown():
    # The legacy fallback must also render "Not assessed", never "Unknown".
    result = _email_auth_from_dns_findings(None)
    assert set(result.values()) == {"Not assessed"}
    assert "Unknown" not in result.values()
