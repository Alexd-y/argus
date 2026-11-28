"""OpenAPI / Swagger / Postman ingest — S6c.

# clean-room reimpl, concept from usestrix/strix (Apache-2.0)

Build a recon endpoint map from an API specification (OpenAPI 2.0 / 3.x or a
Postman collection). This directly strengthens the B2B authorization-regression
offer: every documented endpoint x method becomes an authz test unit.

Pure logic (no network/DB) — fully unit-testable. Gated by
``settings.recon_openapi_ingest_enabled``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


@dataclass
class Endpoint:
    method: str
    path: str
    url: str = ""
    parameters: list[str] = field(default_factory=list)
    operation_id: str = ""
    requires_auth: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "url": self.url,
            "parameters": self.parameters,
            "operation_id": self.operation_id,
            "requires_auth": self.requires_auth,
        }


def _base_url_openapi(spec: dict[str, Any]) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        return str(servers[0].get("url") or "").rstrip("/")
    host = str(spec.get("host") or "").strip()  # swagger 2.0
    if host:
        scheme = "https"
        schemes = spec.get("schemes")
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0])
        base_path = str(spec.get("basePath") or "").rstrip("/")
        return f"{scheme}://{host}{base_path}"
    return ""


def _params(operation: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for p in operation.get("parameters") or []:
        if isinstance(p, dict) and p.get("name"):
            out.append(str(p["name"]))
    return out


def ingest_openapi(spec: dict[str, Any]) -> list[Endpoint]:
    """Parse an OpenAPI/Swagger spec dict into a list of endpoints (fail-soft)."""
    if not isinstance(spec, dict):
        return []
    base = _base_url_openapi(spec)
    global_security = bool(spec.get("security"))
    endpoints: list[Endpoint] = []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            requires_auth = global_security or bool(operation.get("security"))
            url = urljoin(base + "/", str(path).lstrip("/")) if base else ""
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=str(path),
                    url=url,
                    parameters=_params(operation),
                    operation_id=str(operation.get("operationId") or ""),
                    requires_auth=requires_auth,
                )
            )
    return endpoints


def ingest_postman(collection: dict[str, Any]) -> list[Endpoint]:
    """Parse a Postman v2 collection into endpoints (fail-soft, recursive items)."""
    if not isinstance(collection, dict):
        return []
    endpoints: list[Endpoint] = []

    def _walk(items: list[Any]) -> None:
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            if isinstance(entry.get("item"), list):
                _walk(entry["item"])
                continue
            request = entry.get("request")
            if not isinstance(request, dict):
                continue
            method = str(request.get("method") or "GET").upper()
            url_field = request.get("url")
            raw_url = ""
            if isinstance(url_field, dict):
                raw_url = str(url_field.get("raw") or "")
            elif isinstance(url_field, str):
                raw_url = url_field
            if not raw_url:
                continue
            path = urlsplit(raw_url).path or raw_url
            requires_auth = bool(request.get("auth"))
            endpoints.append(
                Endpoint(method=method, path=path, url=raw_url, requires_auth=requires_auth)
            )

    _walk(collection.get("item") or [])
    return endpoints


def ingest_spec(spec: dict[str, Any]) -> list[Endpoint]:
    """Auto-detect OpenAPI/Swagger vs Postman and ingest."""
    if not isinstance(spec, dict):
        return []
    if "openapi" in spec or "swagger" in spec or "paths" in spec:
        return ingest_openapi(spec)
    if "info" in spec and "item" in spec:
        return ingest_postman(spec)
    return []
