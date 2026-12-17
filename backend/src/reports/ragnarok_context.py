"""Single source of truth for the Ragnarøk renderer context (F1.1).

``build_ragnarok_context`` is the ONLY supported way to obtain the ``context``
dict passed to the Ragnarøk renderers (``ragnarok_json`` / ``ragnarok_html`` /
``ragnarok_md`` / ``ragnarok_csv``) and to the bundle assembler. Every customer
download, the ``bundle.zip`` and the completion email build their context here,
so cover meta, filenames and brand are identical across channels.

Before this module the three production call sites each passed only
``{"domain": <raw target URL>}`` and discarded the tier ``template_context``
(``_jctx``); real reports therefore rendered the URL as both client name and
domain, no start/finish time, ``0 Assets Assessed`` and no Target Intelligence
(catalogue DES-ES-04, EXP-CTX-03, PIPE-CTX-01, TIER-ALL-02, VAL-PIPE-02, …).
This builder derives those values from the scan row, report row, the projected
``ReportData`` and the tier ``template_context``.

The builder is async only because it may read the tenant display name and the
terminal scan-timeline timestamp; with ``session=None`` it is a pure function of
its inputs (unit-testable, no DB), falling back to the ReportData snapshot time
and a hostname-derived client name.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from src.core.config import settings

logger = logging.getLogger(__name__)

_DEFAULT_ASSESSMENT_BASIS = "Unauthenticated external security observations."


def report_hostname(target: Any) -> str:
    """Return the bare, lower-case hostname for ``target`` — never the full URL.

    ``https://svalbard.ca/path`` → ``svalbard.ca`` ; ``svalbard.ca:8443`` →
    ``svalbard.ca``. Returns ``""`` for an empty/unparseable target.
    """
    raw = str(target or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        host = urlsplit(candidate).hostname or ""
    except ValueError:  # e.g. "//[bad" → Invalid IPv6 URL
        host = ""
    if not host:  # last-resort manual strip
        host = raw.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return host.strip().strip(".").lower()


def _client_name_from_host(host: str) -> str:
    """Human client name derived from a bare hostname (``heimdall.demo`` →
    ``Heimdall Demo``). Never returns a URL; used only when no tenant/org name
    is available."""
    if not host:
        return "Client"
    label = host[4:] if host.startswith("www.") else host
    words = [w for w in label.replace("-", " ").replace(".", " ").split() if w]
    return " ".join(w.capitalize() for w in words) or "Client"


def report_brand(
    *, client: str | None = None, overrides: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Resolve the customer-facing brand block from settings (+ tenant overrides).

    ``overrides`` keys use the ctx names (``product``, ``company``, ``website``,
    ``productUrl``, ``email``, ``linkedin``, ``x``, ``instagram``,
    ``confidentiality``). ``confidentiality`` is a template with a ``{client}``
    placeholder filled from ``client``.
    """
    o = dict(overrides or {})

    def pick(key: str, default: Any) -> Any:
        v = o.get(key)
        return v if v not in (None, "") else default

    product = pick("product", settings.report_brand_product)
    company = pick("company", settings.report_brand_company)
    confidentiality_tmpl = str(pick("confidentiality", settings.report_brand_confidentiality))
    try:
        confidentiality = confidentiality_tmpl.format(client=client or "the named client")
    except Exception:  # noqa: BLE001 — a bad override template must never break rendering
        confidentiality = confidentiality_tmpl
    return {
        "product": product,
        "company": company,
        "website": pick("website", settings.report_brand_website),
        "productUrl": pick("productUrl", settings.report_brand_product_url),
        "email": pick("email", settings.report_brand_email),
        "linkedin": pick("linkedin", settings.report_brand_linkedin),
        "x": pick("x", settings.report_brand_x),
        "instagram": pick("instagram", settings.report_brand_instagram),
        "confidentiality": confidentiality,
        "footer": f"{product} by {company} · Confidential",
    }


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    iso = getattr(value, "isoformat", None)
    return iso() if callable(iso) else str(value)


def _as_dt(value: Any) -> datetime | None:
    dt: datetime | None = None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt is None:
        return None
    # Normalize to tz-aware UTC so (completed - started) never raises on a
    # naive/aware mix (DB rows are naive-UTC; timeline rows are aware).
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


async def _scan_completed_at(session: Any, scan_id: Any, tenant_id: Any) -> datetime | None:
    """Terminal scan-timeline timestamp (best-effort).

    Uses the latest ``ScanTimeline.created_at`` — the real end of the scan —
    rather than ``Scan.updated_at`` (rewritten by the email idempotency flag).
    """
    if session is None or not scan_id:
        return None
    try:
        from sqlalchemy import func as safunc
        from sqlalchemy import select

        from src.db.models import ScanTimeline

        stmt = select(safunc.max(ScanTimeline.created_at)).where(
            ScanTimeline.scan_id == str(scan_id)
        )
        if tenant_id:
            stmt = stmt.where(ScanTimeline.tenant_id == str(tenant_id))
        res = await session.execute(stmt)
        return res.scalar_one_or_none()
    except Exception:  # noqa: BLE001 — completion time is best-effort enrichment
        logger.debug("ragnarok_context_completed_at_failed", exc_info=True)
        return None


async def _tenant_name(session: Any, tenant_id: Any) -> str | None:
    """Tenant display name, or ``None`` for the default/system tenant or on error."""
    if session is None or not tenant_id or str(tenant_id) == str(settings.default_tenant_id):
        return None
    try:
        from src.db.models import Tenant

        tenant = await session.get(Tenant, str(tenant_id))
        name = getattr(tenant, "name", None)
        return name.strip() if isinstance(name, str) and name.strip() else None
    except Exception:  # noqa: BLE001 — a missing/locked tenant row must not break rendering
        logger.debug("ragnarok_context_tenant_name_failed", exc_info=True)
        return None


async def _load_scan(session: Any, scan_id: Any) -> Any | None:
    """Best-effort load of the Scan row for its ``created_at`` (the real start).

    The on-demand download/bundle paths hold ``report``/``report_data`` but not
    ``scan``; without the row ``startedAt`` would fall back to the snapshot time
    (``report_data.created_at``), which is *later* than ``completedAt`` and makes
    ``durationSeconds`` collapse to ``None``. Loading the scan here keeps every
    channel (download, bundle, email) consistent.
    """
    if session is None or not scan_id:
        return None
    try:
        from src.db.models import Scan

        return await session.get(Scan, str(scan_id))
    except Exception:  # noqa: BLE001 — a missing/locked scan row must not break rendering
        logger.debug("ragnarok_context_load_scan_failed", exc_info=True)
        return None


def _recon_summary(template_context: dict[str, Any] | None) -> dict[str, Any]:
    rs = (template_context or {}).get("recon_summary")
    return rs if isinstance(rs, dict) else {}


def _host_of(item: Any) -> str | None:
    if isinstance(item, str):
        return item.strip().lower() or None
    if isinstance(item, dict):
        for key in ("hostname", "host", "name", "subdomain", "value", "fqdn"):
            v = item.get(key)
            if v:
                return str(v).strip().lower() or None
    return None


def _ip_of(item: Any) -> str | None:
    if isinstance(item, dict):
        for key in ("ipAddress", "ip_address", "ip", "address"):
            v = item.get(key)
            if v:
                return str(v)
    return None


def _web_tested_subdomain_hosts(recon: dict[str, Any]) -> set[str]:
    """Lower-cased hostnames a bounded per-subdomain web probe actually tested.

    REAL-VAL-07: a subdomain is only "tested" when a check ran against it; the
    recon pipeline records the probed hosts under ``security_headers_subdomains``
    (host → result). Absence means discovered-only, never implied-tested.
    """
    tested: set[str] = set()
    probe = recon.get("security_headers_subdomains")
    if isinstance(probe, dict):
        for host in probe:
            h = str(host).strip().lower()
            if h:
                tested.add(h)
    return tested


def _subdomains_block(recon: dict[str, Any], domain: str) -> tuple[dict[str, Any] | None, int]:
    hosts: list[dict[str, Any]] = []
    seen: set[str] = set()
    tested_hosts = _web_tested_subdomain_hosts(recon)
    for item in recon.get("pipeline_subdomains") or []:
        host = _host_of(item)
        if not host or host in seen:
            continue
        seen.add(host)
        ports: list[str] = []
        if isinstance(item, dict):
            for p in item.get("ports") or []:
                ps = str(p).strip()
                if ps and ps not in ports:
                    ports.append(ps)
        hosts.append(
            {
                "hostname": host,
                "ipAddress": _ip_of(item),
                "source": item.get("source") if isinstance(item, dict) else None,
                "ports": ports,
                "tested": host in tested_hosts,
            }
        )
    if not hosts:
        return None, 0
    return (
        {
            "target": domain,
            "discovered": len(hosts),
            "method": recon.get("subdomain_methods") or recon.get("subdomain_sources") or [],
            "hosts": hosts,
        },
        len(hosts),
    )


def _finding_host(finding: Any) -> str | None:
    for attr in ("affected_asset", "affected_endpoint"):
        value = getattr(finding, attr, None) if not isinstance(finding, dict) else finding.get(attr)
        host = report_hostname(value) if value else None
        if host:
            return host
    return None


def _hosts_assessed(recon: dict[str, Any], report_data: Any, domain: str) -> int | None:
    hosts: set[str] = set()
    if domain:
        hosts.add(domain)
    for key in ("pipeline_live_hosts", "pipeline_subdomains"):
        for item in recon.get(key) or []:
            host = _host_of(item)
            if host:
                hosts.add(host)
    for finding in getattr(report_data, "findings", None) or []:
        host = _finding_host(finding)
        if host:
            hosts.add(host)
    return len(hosts) or None


def _tier_payload(tier: str, tc: dict[str, Any]) -> dict[str, Any]:
    """Tier-gated data payload carried for the F3 renderer sections (data only;
    F3 renders it). Never serialized to customer bytes — it stays in the context.
    """
    payload: dict[str, Any] = {}
    intel = tc.get("midgard_intel") or (tc.get("midgard_free_payload") or {}).get(
        "target_intelligence"
    )
    if intel:
        payload["intel"] = intel
    if tier in ("asgard", "valhalla"):
        ap = tc.get("asgard_payload") or {}
        if ap.get("tls_analysis"):
            payload["tls"] = ap["tls_analysis"]
        if ap.get("header_analysis"):
            payload["headers"] = ap["header_analysis"]
    return payload


def _minimal_context(target: Any, tenant_overrides: dict[str, Any] | None) -> dict[str, Any]:
    """Fail-soft context for when the full build raises unexpectedly, so a live
    download or email render degrades (names + brand, no scan facts) instead of
    breaking.
    """
    domain = report_hostname(target)
    client_name = _client_name_from_host(domain)
    brand = report_brand(client=client_name, overrides=tenant_overrides)
    return {
        "domain": domain,
        "clientName": client_name,
        "assessmentName": f"{domain} External Assessment" if domain else "External Assessment",
        "initiatedBy": brand["company"],
        "startedAt": None,
        "completedAt": None,
        "durationSeconds": None,
        "scanId": None,
        "reportDate": datetime.now(UTC).isoformat(),
        "hostsAssessed": None,
        "subdomainsDiscovered": None,
        "subdomains": None,
        "assessmentBasis": _DEFAULT_ASSESSMENT_BASIS,
        "note": None,
        "brand": brand,
        "pricingUrl": None,
        "argus": {},
    }


async def build_ragnarok_context(
    session: Any = None,
    *,
    scan: Any = None,
    report: Any = None,
    report_data: Any = None,
    template_context: dict[str, Any] | None = None,
    tier: str = "midgard",
    scan_id: Any = None,
    tenant_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the one renderer context for a scan/report (F1.1).

    Callers pass whatever rows they hold; anything missing is derived from the
    others or from ``template_context``. ``session`` is used only for the
    optional tenant-name and terminal-timeline enrichments and may be ``None``.

    This never raises: on an unexpected enrichment error it logs and returns a
    minimal names-and-brand context so a live download or email render survives.
    """
    try:
        return await _build_ragnarok_context(
            session,
            scan=scan,
            report=report,
            report_data=report_data,
            template_context=template_context,
            tier=tier,
            scan_id=scan_id,
            tenant_overrides=tenant_overrides,
        )
    except Exception:  # noqa: BLE001 — a live download/email must never break on enrichment
        logger.warning("ragnarok_context_build_failed", exc_info=True)
        target = (
            getattr(report, "target", None)
            or getattr(report_data, "target", None)
            or getattr(scan, "target_url", None)
            or (template_context or {}).get("target")
        )
        return _minimal_context(target, tenant_overrides)


async def _build_ragnarok_context(
    session: Any = None,
    *,
    scan: Any = None,
    report: Any = None,
    report_data: Any = None,
    template_context: dict[str, Any] | None = None,
    tier: str = "midgard",
    scan_id: Any = None,
    tenant_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tier = str(tier or "midgard").strip().lower()
    tc = template_context or {}

    scan_id = (
        scan_id
        or getattr(scan, "id", None)
        or getattr(report, "scan_id", None)
        or getattr(report_data, "scan_id", None)
        or tc.get("scan_id")
    )
    tenant_id = (
        getattr(scan, "tenant_id", None)
        or getattr(report, "tenant_id", None)
        or getattr(report_data, "tenant_id", None)
        or tc.get("tenant_id")
    )
    target = (
        getattr(report, "target", None)
        or getattr(report_data, "target", None)
        or getattr(scan, "target_url", None)
        or tc.get("target")
    )
    domain = report_hostname(target)

    # The download/bundle paths don't pass ``scan=``; load it so ``startedAt`` is
    # the real scan start, not the report snapshot time (D1).
    if scan is None and session is not None and scan_id:
        scan = await _load_scan(session, scan_id)

    completed_dt = await _scan_completed_at(session, scan_id, tenant_id)
    if completed_dt is None:
        completed_dt = _as_dt(getattr(report_data, "created_at", None)) or _as_dt(
            getattr(report, "created_at", None)
        )
    started_dt = _as_dt(getattr(scan, "created_at", None))
    if started_dt is None:
        # Last resort: the report snapshot time is a *start* only when it isn't
        # already past completion (otherwise it would be the end, not the start).
        cand = _as_dt(getattr(report_data, "created_at", None))
        if cand and (completed_dt is None or cand <= completed_dt):
            started_dt = cand
    duration_seconds: int | None = None
    if started_dt and completed_dt:
        delta = (completed_dt - started_dt).total_seconds()
        if delta >= 0:
            duration_seconds = int(delta)

    client_name = await _tenant_name(session, tenant_id)
    if not client_name:
        client_name = tc.get("client_name") or _client_name_from_host(domain)

    brand = report_brand(client=client_name, overrides=tenant_overrides)

    recon = _recon_summary(tc)
    subdomains, subs_count = _subdomains_block(recon, domain) if tier == "valhalla" else (None, 0)
    if not subs_count:
        subs_count = len(
            {h for h in (_host_of(i) for i in (recon.get("pipeline_subdomains") or [])) if h}
        )
    hosts_assessed = _hosts_assessed(recon, report_data, domain)

    public_base = str(getattr(settings, "public_report_base_url", "") or "").rstrip("/")
    if scan_id and public_base:
        pricing_url: str | None = f"{public_base}/pricing?scan={scan_id}"
    elif public_base:
        pricing_url = f"{public_base}/pricing"
    else:
        pricing_url = None

    ctx: dict[str, Any] = {
        "domain": domain,
        "clientName": client_name,
        "assessmentName": tc.get("assessment_name") or f"{domain} External Assessment",
        "initiatedBy": brand["company"],
        "startedAt": _iso(started_dt),
        "completedAt": _iso(completed_dt),
        "durationSeconds": duration_seconds,
        "scanId": str(scan_id) if scan_id else None,
        "reportDate": datetime.now(UTC).isoformat(),
        "hostsAssessed": hosts_assessed,
        "subdomainsDiscovered": subs_count or None,
        "subdomains": subdomains,
        "assessmentBasis": _DEFAULT_ASSESSMENT_BASIS,
        "note": None,
        "brand": brand,
        "pricingUrl": pricing_url,
        # F3 payload (data only; F3 renders it). Kept in the context, never
        # serialized into customer bytes.
        "argus": _tier_payload(tier, tc),
    }
    return ctx


__all__ = ["build_ragnarok_context", "report_brand", "report_hostname"]
