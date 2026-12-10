"""DNS-security recon coordinator (Block 2 wiring).

Orchestrates the pure analyzers (DNS records, DNSSEC, SPF/DMARC/DKIM, AXFR,
subdomains, breach) behind an *injected* async command runner so it stays free
of circular imports and is deterministically unit-testable with a fake runner.

The handler layer supplies ``run_cmd`` (a thin adapter over ``execute_command``)
and the analyzers turn tool output into findings + a subdomain list, which
recon threads into the report and the AttackSurface.

The cheap, passive, dig-only email-authentication + DNSSEC posture is split into
``collect_email_auth_posture`` so it can run on *every* profile including the
free quick one (D6 / REAL-MID-07), while the heavier checks (CAA, AXFR, subdomain
enumeration, breach lookups) stay behind ``collect_dns_security_findings``.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from src.recon.dns_security.data_exposure import collect_breach_exposure
from src.recon.dns_security.dns_records import analyze_axfr, analyze_caa
from src.recon.dns_security.dnssec import analyze_dnssec, dnssec_signed
from src.recon.dns_security.email_auth import (
    analyze_dkim,
    analyze_dmarc,
    analyze_spf,
    dkim_present,
    dkim_record,
    dmarc_present,
    spf_present,
)
from src.recon.dns_security.subdomains import parse_subdomains
from src.recon.dns_security.xposed_exposure import collect_xposed_exposure

logger = logging.getLogger(__name__)

# Async runner: (command, use_sandbox) -> {"stdout": str, "success": bool, ...}
RunCmd = Callable[[str, bool], Awaitable[dict[str, Any]]]

# Commonly-used DKIM selectors probed blind.
_DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "mail",
)

# Explicit per-check posture statuses (REAL-MID-07): derived from the probe
# *outcome*, never inferred from finding titles.
STATUS_PRESENT = "present"
STATUS_SIGNED = "signed"
STATUS_MISSING = "missing"
STATUS_WEAK = "weak"
STATUS_NOT_ASSESSED = "not_assessed"


def _stdout(result: Any) -> str:
    if isinstance(result, dict):
        out = result.get("stdout")
        return out if isinstance(out, str) else ""
    return ""


def _short_records(text: str) -> list[str]:
    return [ln.strip().strip('"') for ln in text.splitlines() if ln.strip()]


async def _safe_run(run_cmd: RunCmd, cmd: str, use_sandbox: bool = False) -> tuple[str, bool]:
    """Return ``(stdout, ok)`` where ok means the probe ran successfully.

    A ``+short`` query returns empty with exit 0 for a genuinely absent record;
    that is a successful probe (ok=True, empty text). A raised exception or a
    non-success result is treated as "unknown" (ok=False), not "absent".
    """
    try:
        result = await run_cmd(cmd, use_sandbox)
    except Exception as exc:  # noqa: BLE001 — a failed probe must not break recon
        logger.debug("dns_probe_failed", extra={"cmd": cmd[:60], "error": str(exc)})
        return "", False
    text = _stdout(result)
    ok = bool(result.get("success", True)) if isinstance(result, dict) else False
    return text, ok


def _first_dnskey_line(text: str) -> str:
    for ln in _short_records(text):
        if "dnskey" in ln.lower():
            return ln[:500]
    return ""


async def collect_email_auth_posture(
    domain: str,
    *,
    run_cmd: RunCmd,
    dkim_selectors: tuple[str, ...] = _DEFAULT_DKIM_SELECTORS,
) -> tuple[dict[str, dict[str, str]], list[dict[str, Any]]]:
    """Cheap, dig-only email-authentication + DNSSEC posture for every profile.

    Runs ONLY passive dig probes — DNSKEY (DNSSEC), apex TXT (SPF), ``_dmarc`` TXT
    (DMARC) and DKIM selector probes — with no subfinder, AXFR or breach lookups,
    so it is cheap/passive enough to run on the free quick profile (D6).

    Returns ``(posture, findings)``:

    * ``posture`` maps each check (``dnssec``/``spf``/``dmarc``/``dkim``) to
      ``{"status": ..., "record": ...}`` with a status derived from the probe
      *outcome*, not inferred from finding titles: a probe that did not run →
      ``not_assessed``; a probe that ran and found the record → ``present`` /
      ``signed`` (``weak`` when the analyzer flagged a policy weakness); a probe
      that ran and found nothing → ``missing``.
    * ``findings`` is the analyzers' output (missing / weak issues) ready to merge
      into the scan as locked titles.

    Never raises: any individual probe failure degrades that check to
    ``not_assessed`` and a debug log.
    """
    posture: dict[str, dict[str, str]] = {
        "dnssec": {"status": STATUS_NOT_ASSESSED, "record": ""},
        "spf": {"status": STATUS_NOT_ASSESSED, "record": ""},
        "dmarc": {"status": STATUS_NOT_ASSESSED, "record": ""},
        "dkim": {"status": STATUS_NOT_ASSESSED, "record": ""},
    }
    findings: list[dict[str, Any]] = []

    # DNSSEC.
    dnssec_out, dnssec_ok = await _safe_run(
        run_cmd, f"dig {domain} DNSKEY +dnssec +noall +answer +comments"
    )
    if dnssec_ok:
        findings.extend(analyze_dnssec(domain, dnssec_out))
        if dnssec_signed(dnssec_out):
            posture["dnssec"] = {"status": STATUS_SIGNED, "record": _first_dnskey_line(dnssec_out)}
        else:
            posture["dnssec"] = {"status": STATUS_MISSING, "record": ""}

    # SPF (apex TXT).
    txt_out, txt_ok = await _safe_run(run_cmd, f"dig {domain} TXT +short")
    if txt_ok:
        txt_records = _short_records(txt_out)
        spf_findings = analyze_spf(domain, txt_records)
        findings.extend(spf_findings)
        if spf_present(txt_records):
            spf_rec = next((r for r in txt_records if r.strip().lower().startswith("v=spf1")), "")
            posture["spf"] = {
                "status": STATUS_WEAK if spf_findings else STATUS_PRESENT,
                "record": spf_rec[:500],
            }
        else:
            posture["spf"] = {"status": STATUS_MISSING, "record": ""}

    # DMARC (_dmarc TXT).
    dmarc_out, dmarc_ok = await _safe_run(run_cmd, f"dig _dmarc.{domain} TXT +short")
    if dmarc_ok:
        dmarc_records = _short_records(dmarc_out)
        dmarc_findings = analyze_dmarc(domain, dmarc_records)
        findings.extend(dmarc_findings)
        if dmarc_present(dmarc_records):
            dmarc_rec = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), "")
            posture["dmarc"] = {
                "status": STATUS_WEAK if dmarc_findings else STATUS_PRESENT,
                "record": dmarc_rec[:500],
            }
        else:
            posture["dmarc"] = {"status": STATUS_MISSING, "record": ""}

    # DKIM (selector probes).
    dkim_by_selector: dict[str, list[str]] = {}
    dkim_any_ok = False
    for selector in dkim_selectors:
        sel_out, sel_ok = await _safe_run(run_cmd, f"dig {selector}._domainkey.{domain} TXT +short")
        dkim_any_ok = dkim_any_ok or sel_ok
        dkim_by_selector[selector] = _short_records(sel_out)
    if dkim_any_ok:
        findings.extend(analyze_dkim(domain, dkim_by_selector))
        if dkim_present(dkim_by_selector):
            posture["dkim"] = {
                "status": STATUS_PRESENT,
                "record": dkim_record(dkim_by_selector)[:500],
            }
        else:
            posture["dkim"] = {"status": STATUS_MISSING, "record": ""}

    return posture, findings


async def collect_dns_security_findings(
    domain: str,
    *,
    run_cmd: RunCmd,
    emails: list[str] | None = None,
    dkim_selectors: tuple[str, ...] = _DEFAULT_DKIM_SELECTORS,
) -> tuple[list[str], list[dict[str, Any]], dict[str, dict[str, str]]]:
    """Run all DNS/email-security probes for ``domain``.

    Returns ``(subdomains, findings, posture)``. The email-auth + DNSSEC portion
    is delegated to :func:`collect_email_auth_posture` (shared with the quick
    profile) and this function adds the heavier CAA / AXFR / subdomain / breach
    checks on top. Never raises: any individual probe failure degrades to no data
    for that check and a debug log. A "missing" finding is only emitted when the
    corresponding probe actually *ran* (exit 0 / produced output) — a failed
    probe (network/timeout) is treated as "unknown", not "absent", to avoid false
    negatives being reported as findings.
    """
    # Email-auth + DNSSEC posture (shared, cheap, dig-only).
    posture, findings = await collect_email_auth_posture(
        domain, run_cmd=run_cmd, dkim_selectors=dkim_selectors
    )
    subdomains: list[str] = []

    # CAA (dedicated query — ANY is unreliable/often refused).
    caa_out, caa_ok = await _safe_run(run_cmd, f"dig {domain} CAA +short")
    if caa_ok:
        caa_records = {"CAA": _short_records(caa_out)} if caa_out.strip() else {}
        findings.extend(analyze_caa(domain, caa_records))

    # AXFR against each nameserver (dedicated NS query).
    ns_out, ns_ok = await _safe_run(run_cmd, f"dig {domain} NS +short")
    nameservers = [h.rstrip(".") for h in _short_records(ns_out)] if ns_ok else []
    for ns_host in nameservers[:4]:
        if not ns_host:
            continue
        axfr_out, axfr_ok = await _safe_run(run_cmd, f"dig AXFR {domain} @{ns_host}")
        if axfr_ok:
            findings.extend(analyze_axfr(domain, axfr_out, nameserver=ns_host))

    # Subdomain enumeration (subfinder, sandboxed).
    subfinder_out, _ = await _safe_run(run_cmd, f"subfinder -silent -d {domain}", True)
    if subfinder_out:
        subdomains = parse_subdomains([subfinder_out], domain)

    # Breach / credential exposure for collected emails (gated on HIBP_API_KEY).
    if emails:
        try:
            findings.extend(await collect_breach_exposure(domain, emails))
        except Exception as exc:  # noqa: BLE001 — HIBP failure must not break recon
            logger.debug("breach_check_failed", extra={"error": str(exc)})
        # XposedOrNot (keyless, gated on settings.xposedornot_enabled).
        try:
            findings.extend(await collect_xposed_exposure(domain, emails))
        except Exception as exc:  # noqa: BLE001 — XoN failure must not break recon
            logger.debug("xposed_check_failed", extra={"error": str(exc)})

    return subdomains, findings, posture


__all__ = ["collect_dns_security_findings", "collect_email_auth_posture"]
