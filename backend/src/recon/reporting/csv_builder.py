"""CSV report builders for recon data — asset, service, API, parameter inventories."""

import csv
import io
import logging
from urllib.parse import urlparse

from src.schemas.recon.stage3_readiness import ROUTE_CLASSIFICATION_CSV_COLUMNS

logger = logging.getLogger(__name__)

# Path-to-classification mapping for route_classification when route_inventory has no classification.
# /login, /signin -> auth; /admin -> admin; etc.
_PATH_CLASSIFICATION_MAP: list[tuple[str, str]] = [
    ("login", "login_flow"),
    ("signin", "login_flow"),
    ("reset", "password_reset_flow"),
    ("forgot", "password_reset_flow"),
    ("contact", "contact_flow"),
    ("portal", "portal_flow"),
    ("admin", "admin_flow"),
    ("account", "account_flow"),
    ("user", "user_flow"),
]


def _derive_classification_from_path(path_or_url: str) -> str:
    """Derive classification from path/URL when route_inventory has no classification column."""
    lowered = (path_or_url or "").lower()
    for marker, cls in _PATH_CLASSIFICATION_MAP:
        if marker in lowered:
            return cls
    return "public_page"


def build_route_classification_from_inventory(
    route_inventory_rows: list[dict],
    *,
    route_key: str = "route_path",
    url_key: str = "url",
    host_key: str = "host",
    classification_key: str = "classification",
    discovery_source_key: str = "discovery_source",
    evidence_ref_key: str = "evidence_ref",
) -> str:
    """Build route_classification.csv from route_inventory rows.

    Aggregates route, host, classification, discovery_source, evidence_ref.
    Derives classification from path patterns when route_inventory has no classification column
    (e.g. /login, /signin -> login_flow; /admin -> admin_flow).

    Args:
        route_inventory_rows: List of dicts from route_inventory.csv (or in-memory route_rows).
        route_key: Key for route path (default: route_path).
        url_key: Key for full URL, used when route_path missing (default: url).
        host_key: Key for host (default: host).
        classification_key: Key for classification; if empty, derived from path (default: classification).
        discovery_source_key: Key for discovery source (default: discovery_source).
        evidence_ref_key: Key for evidence ref (default: evidence_ref).

    Returns:
        CSV string with columns from ROUTE_CLASSIFICATION_CSV_COLUMNS.
    """
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(list(ROUTE_CLASSIFICATION_CSV_COLUMNS))

    seen: set[tuple[str, str]] = set()
    for row in route_inventory_rows:
        route_path = str(row.get(route_key, "") or "").strip()
        if not route_path:
            url = str(row.get(url_key, "") or "")
            if url:
                parsed = urlparse(url)
                route_path = parsed.path or "/"
        if not route_path:
            continue

        host = str(row.get(host_key, "") or "").strip()
        if not host:
            url = str(row.get(url_key, "") or "")
            if url:
                host = urlparse(url).netloc.lower()
        if not host:
            continue

        key = (route_path, host)
        if key in seen:
            continue
        seen.add(key)

        classification = str(row.get(classification_key, "") or "").strip()
        if not classification:
            classification = _derive_classification_from_path(row.get(url_key, "") or route_path)

        discovery_source = str(row.get(discovery_source_key, "") or "").strip()
        if not discovery_source:
            discovery_source = "unknown"

        evidence_ref = str(row.get(evidence_ref_key, "") or "").strip()

        writer.writerow(
            [
                route_path,
                host,
                classification,
                discovery_source,
                evidence_ref,
            ]
        )

    return output.getvalue()
