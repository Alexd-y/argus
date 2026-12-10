"""F6.4 — signed, expiring customer document links for the bundle email.

The bundle email must carry links that resolve when the customer clicks them,
without exposing the authenticated backend API or an internal storage URL
(FE-EMAIL-01 / EXP-EMAIL-10 / REAL-PIPE-06). Each document link is an HMAC-SHA256
capability over ``scan_id|document|format|exp`` keyed by ``REPORT_LINK_SIGNING_KEY``
(shared with the public download route), with a 7-day TTL. The signature itself is
the authorization — the link needs no session — so the public route verifies the
signature and expiry and streams the STORED object for the scan's own tier.

No secret, no tenant id and no storage key appears in the link; only the scan id,
document, format and expiry, plus the signature.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from urllib.parse import urlencode

from src.core.config import settings

logger = logging.getLogger(__name__)

#: 7 days, per §5.2.
LINK_TTL_SECONDS = 7 * 24 * 3600


def signing_configured() -> bool:
    return bool((getattr(settings, "report_link_signing_key", "") or "").strip())


def _canonical(scan_id: str, document: str, fmt: str, exp: int) -> bytes:
    return f"{scan_id}|{document}|{fmt}|{int(exp)}".encode()


def sign_report_link(scan_id: str, document: str, fmt: str, exp: int) -> str:
    """HMAC-SHA256 hex signature over ``scan_id|document|format|exp``.

    Raises ``RuntimeError`` when no signing key is configured — callers gate on
    :func:`signing_configured` first so the email degrades to the results link.
    """
    key = (getattr(settings, "report_link_signing_key", "") or "").strip()
    if not key:
        raise RuntimeError("REPORT_LINK_SIGNING_KEY is not configured")
    return hmac.new(
        key.encode("utf-8"), _canonical(scan_id, document, fmt, exp), hashlib.sha256
    ).hexdigest()


def verify_report_link(
    scan_id: str, document: str, fmt: str, exp: int, sig: str, *, now: int
) -> bool:
    """Constant-time verify of signature + expiry (``now`` is unix seconds)."""
    key = (getattr(settings, "report_link_signing_key", "") or "").strip()
    if not key or not sig:
        return False
    try:
        exp_i = int(exp)
    except (TypeError, ValueError):
        return False
    if exp_i < int(now):
        return False
    expected = hmac.new(
        key.encode("utf-8"), _canonical(scan_id, document, fmt, exp_i), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, str(sig))


def build_signed_document_url(base: str, scan_id: str, document: str, fmt: str, exp: int) -> str:
    """Build the customer download URL carrying the signature and expiry.

    Points at the customer-facing Next download route (EXP-EMAIL-10), which accepts
    a valid ``sig`` + ``exp`` as an alternative to the download cookie and forwards
    to the backend. Never the authenticated ``/api/v1/reports/...`` path and never a
    presigned storage URL (which would leak the storage host).
    """
    sig = sign_report_link(scan_id, document, fmt, exp)
    qs = urlencode({"format": fmt, "document": document, "exp": int(exp), "sig": sig})
    return f"{base.rstrip('/')}/api/scans/{scan_id}/report?{qs}"
