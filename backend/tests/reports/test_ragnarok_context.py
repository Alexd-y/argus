"""F1.1/F1.4/F1.6 — the single renderer context, brand resolution and filename
helpers. These are the keystone of stage F1: before them every production call
site passed only ``{"domain": <url>}`` so reports showed the URL as client and
domain, empty dates, ``0 Assets Assessed`` and triple-branding (ARGUS / Ragnarok
Security / Svalbard). The end-to-end test encodes F1's "Done when" for the
context: ``report.client.name`` is not the URL, ``scope.domain`` is the bare
host, and ``startedAt``/``completedAt``/``durationSeconds`` are non-null.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from src.api.schemas import Finding
from src.reports.generators import ReportData, ReportSummary
from src.reports.ragnarok_bundle import bundle_filename, bundle_stem
from src.reports.ragnarok_context import (
    build_ragnarok_context,
    report_brand,
    report_hostname,
)
from src.reports.renderers.ragnarok_json import render_ragnarok_json_str
from src.reports.report_bundle import ReportTier
from src.reports.tier_classifier import classify_for_tier

_STARTED = datetime(2026, 12, 7, 7, 56, 4, tzinfo=UTC)
_COMPLETED_ISO = "2026-12-07T09:15:28+00:00"


# --------------------------------------------------------------------------- #
# report_hostname — bare host, never the URL                                   #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "target,expected",
    [
        ("https://svalbard.ca", "svalbard.ca"),
        ("https://svalbard.ca/path?q=1", "svalbard.ca"),
        ("http://svalbard.ca:8443/", "svalbard.ca"),
        ("svalbard.ca", "svalbard.ca"),
        ("SVALBARD.CA", "svalbard.ca"),
        ("", ""),
    ],
)
def test_report_hostname(target: str, expected: str) -> None:
    assert report_hostname(target) == expected


# --------------------------------------------------------------------------- #
# report_brand — from settings, no literal, {client} filled                    #
# --------------------------------------------------------------------------- #
def test_report_brand_defaults_and_confidentiality() -> None:
    brand = report_brand(client="Heimdall Demo")
    assert brand["product"] == "Ragnarøk"
    assert brand["company"] == "Svalbard Security"
    assert brand["footer"] == "Ragnarøk by Svalbard Security · Confidential"
    assert "Heimdall Demo" in brand["confidentiality"]
    # The internal codename must never be the brand.
    assert "ARGUS" not in json.dumps(brand)


def test_report_brand_overrides_win() -> None:
    brand = report_brand(client="Acme", overrides={"product": "Fenrir", "email": "x@acme.test"})
    assert brand["product"] == "Fenrir"
    assert brand["email"] == "x@acme.test"
    assert brand["footer"].startswith("Fenrir by ")


# --------------------------------------------------------------------------- #
# build_ragnarok_context — the keystone (session-free unit form)               #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_build_context_scalars_without_session() -> None:
    scan = SimpleNamespace(
        id="scan-123", tenant_id="t1", target_url="https://svalbard.ca", created_at=_STARTED
    )
    rd = SimpleNamespace(
        created_at=_COMPLETED_ISO, scan_id="scan-123", tenant_id="t1",
        target="https://svalbard.ca", findings=[],
    )
    ctx = await build_ragnarok_context(
        None, scan=scan, report_data=rd, template_context={}, tier="midgard"
    )
    assert ctx["domain"] == "svalbard.ca"  # bare host, not the URL
    assert ctx["clientName"] and "://" not in ctx["clientName"]  # never the URL
    assert ctx["clientName"] != "https://svalbard.ca"
    assert ctx["startedAt"] == _STARTED.isoformat()
    assert ctx["completedAt"] == _COMPLETED_ISO
    assert ctx["durationSeconds"] == int((datetime.fromisoformat(_COMPLETED_ISO) - _STARTED).total_seconds())
    assert ctx["scanId"] == "scan-123"
    assert ctx["brand"]["product"] == "Ragnarøk"
    assert ctx["initiatedBy"] == "Svalbard Security"


@pytest.mark.asyncio
async def test_build_context_subdomains_valhalla_only() -> None:
    scan = SimpleNamespace(
        id="s1", tenant_id="t1", target_url="https://svalbard.ca", created_at=_STARTED
    )
    rd = SimpleNamespace(created_at=_COMPLETED_ISO, scan_id="s1", tenant_id="t1", target="https://svalbard.ca", findings=[])
    tc = {
        "recon_summary": {
            "pipeline_live_hosts": ["svalbard.ca"],
            "pipeline_subdomains": [
                "db.svalbard.ca",
                {"hostname": "api.svalbard.ca", "ipAddress": "1.2.3.4", "source": "crtsh"},
            ],
        }
    }
    val = await build_ragnarok_context(None, scan=scan, report_data=rd, template_context=tc, tier="valhalla")
    assert val["subdomains"] is not None
    assert val["subdomains"]["discovered"] == 2
    assert {h["hostname"] for h in val["subdomains"]["hosts"]} == {"db.svalbard.ca", "api.svalbard.ca"}
    assert val["subdomainsDiscovered"] == 2
    assert val["hostsAssessed"] and val["hostsAssessed"] >= 3  # apex + 2 subdomains

    # Overview/Continuous never carry a subdomains block.
    mid = await build_ragnarok_context(None, scan=scan, report_data=rd, template_context=tc, tier="midgard")
    assert mid["subdomains"] is None


# --------------------------------------------------------------------------- #
# F1.4 filename helpers                                                        #
# --------------------------------------------------------------------------- #
def test_bundle_stem_and_filename() -> None:
    ctx = {"clientName": "Heimdall Demo", "domain": "heimdall.demo", "completedAt": "2026-11-28T17:46:38+00:00"}
    assert bundle_stem(ctx) == "Heimdall-Demo_heimdall.demo_2026-11-28"
    assert bundle_filename(ctx, "fix_actions", "pdf") == "Heimdall-Demo_heimdall.demo_2026-11-28_fix-actions.pdf"
    # hyphenated kind is accepted too, and the machine/archive kinds resolve.
    assert bundle_filename(ctx, "fix-actions", "pdf").endswith("_fix-actions.pdf")
    assert bundle_filename(ctx, "report", "json").endswith("_report.json")
    assert bundle_filename(ctx, "findings", "csv").endswith("_findings.csv")
    assert bundle_filename(ctx, "data", "zip").endswith("_data.zip")
    assert bundle_filename(ctx, "bundle", "zip").endswith("_bundle.zip")


# --------------------------------------------------------------------------- #
# End-to-end — F1 "Done when" for the context, through the JSON renderer        #
# --------------------------------------------------------------------------- #
def _real_report_data() -> ReportData:
    return ReportData(
        report_id="r1",
        target="https://svalbard.ca",
        tenant_id="t1",
        scan_id="scan-123",
        created_at=_COMPLETED_ISO,
        summary=ReportSummary(critical=1, high=0, medium=1, low=0, info=0),
        findings=[
            Finding(finding_id="idc", severity="critical", title="Critical RDP exposed", description="d" * 40, cwe="CWE-16"),
            Finding(finding_id="idm", severity="medium", title="Medium verbose errors", description="d", cwe="CWE-200"),
        ],
        technologies=[],
    )


@pytest.mark.asyncio
async def test_json_report_meta_is_real_not_url() -> None:
    scan = SimpleNamespace(id="scan-123", tenant_id="t1", target_url="https://svalbard.ca", created_at=_STARTED)
    rd = _real_report_data()
    ctx = await build_ragnarok_context(None, scan=scan, report_data=rd, template_context={}, tier="midgard")
    projected = classify_for_tier(rd, ReportTier.MIDGARD)
    doc = json.loads(render_ragnarok_json_str(projected, tier="midgard", context=ctx))

    report = doc["report"]
    assert report["client"]["name"] != "https://svalbard.ca"  # F1 Done-when
    assert "://" not in report["client"]["name"]
    assert report["scope"]["domain"] == "svalbard.ca"  # bare host
    assert report["startedAt"] == _STARTED.isoformat()
    assert report["completedAt"] == _COMPLETED_ISO
    assert report["durationSeconds"] is not None and report["durationSeconds"] > 0


# --------------------------------------------------------------------------- #
# D1 regression — the download/bundle paths pass no ``scan=``; the builder must #
# load it so ``startedAt`` is the real scan start (not the report snapshot) and #
# ``durationSeconds`` is positive. Also exercises the naive/aware mix (D2a).     #
# --------------------------------------------------------------------------- #
class _FakeResult:
    def __init__(self, value: object) -> None:
        self._value = value

    def scalar_one_or_none(self) -> object:
        return self._value


class _FakeSession:
    """Minimal async-session double: ``get`` by model name, ``execute`` → max()."""

    def __init__(self, *, scan: object = None, completed: object = None) -> None:
        self._scan = scan
        self._completed = completed

    async def get(self, model: object, pk: object) -> object:
        return self._scan if getattr(model, "__name__", "") == "Scan" else None

    async def execute(self, _stmt: object) -> _FakeResult:
        return _FakeResult(self._completed)


@pytest.mark.asyncio
async def test_download_path_loads_scan_for_duration() -> None:
    # DB-style naive-UTC scan start + aware terminal-timeline completion.
    scan_started_naive = datetime(2026, 12, 7, 7, 56, 4)  # noqa: DTZ001 — mimics naive DB row
    completed_aware = datetime.fromisoformat(_COMPLETED_ISO)
    loaded_scan = SimpleNamespace(
        id="scan-123",
        tenant_id="t1",
        target_url="https://svalbard.ca",
        created_at=scan_started_naive,
    )
    session = _FakeSession(scan=loaded_scan, completed=completed_aware)

    # The report snapshot is a full day AFTER completion (a re-download): it must
    # never be used as the start.
    rd = SimpleNamespace(
        created_at="2026-12-08T00:00:00+00:00",
        scan_id="scan-123",
        tenant_id="t1",
        target="https://svalbard.ca",
        findings=[],
    )
    report = SimpleNamespace(
        target="https://svalbard.ca", scan_id="scan-123", tenant_id="t1",
        created_at="2026-12-08T00:00:00+00:00",
    )

    # Download-style call: session + report + report_data + scan_id, but NO scan.
    ctx = await build_ragnarok_context(
        session, report=report, report_data=rd, scan_id="scan-123", tier="midgard"
    )

    assert ctx["startedAt"] == scan_started_naive.replace(tzinfo=UTC).isoformat()
    assert ctx["completedAt"] == _COMPLETED_ISO
    expected = int((completed_aware - scan_started_naive.replace(tzinfo=UTC)).total_seconds())
    assert ctx["durationSeconds"] == expected
    assert ctx["durationSeconds"] > 0  # not collapsed to None/0 by the snapshot


@pytest.mark.asyncio
async def test_locked_finding_source_is_brand_not_argus() -> None:
    """A locked (Overview) finding must name the product as its source, never the
    internal codename ARGUS (§2 rule 4 / F1.6)."""
    scan = SimpleNamespace(id="scan-123", tenant_id="t1", target_url="https://svalbard.ca", created_at=_STARTED)
    rd = _real_report_data()
    ctx = await build_ragnarok_context(None, scan=scan, report_data=rd, template_context={}, tier="midgard")
    projected = classify_for_tier(rd, ReportTier.MIDGARD)
    doc = json.loads(render_ragnarok_json_str(projected, tier="midgard", context=ctx))

    # F5.1 — the per-finding visibility aid now lives under the single ``argus``
    # extension key (the canonical finding carries only the sample's compliance labels).
    vis = doc["argus"]["findings"]
    locked = [f for f in doc["findings"] if vis.get(f["id"], {}).get("locked")]
    assert locked, "Overview must lock at least one finding"
    for f in locked:
        assert f["source"]["name"] == "Ragnarøk"
        assert f["source"]["name"] != "ARGUS"
