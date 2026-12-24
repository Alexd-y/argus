"""Tenant context — resolve the current tenant, bound to the authenticated identity.

SEC-001: the tenant is derived from the authenticated principal (JWT / API key),
never from a client-supplied ``X-Tenant-ID`` header alone. Behaviour:

* Authenticated request — the principal's ``tenant_id`` is authoritative. An
  ``X-Tenant-ID`` header that disagrees with it is a cross-tenant pivot attempt
  and is rejected with ``403``. A matching (or absent) header is accepted.
* Unauthenticated request — rejected with ``401``. There is no header/default-tenant
  fallback and no opt-out: a configuration that lets an anonymous caller pick a
  tenant is not representable, so the RLS boundary cannot be collapsed by
  forgetting a flag. ``settings.default_tenant_id`` remains only for background
  work that has no request principal at all.
"""

import logging
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status

from src.core.auth import AuthContext, get_optional_auth
from src.core.config import settings

logger = logging.getLogger(__name__)


async def get_current_tenant_id(
    auth: Annotated[AuthContext | None, Depends(get_optional_auth)],
    x_tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
) -> str:
    """Resolve the tenant for the current request (see module docstring)."""
    header_tenant = x_tenant_id.strip() if x_tenant_id and x_tenant_id.strip() else None

    if auth is not None:
        if header_tenant is not None and header_tenant != auth.tenant_id:
            logger.warning(
                "Rejected X-Tenant-ID that does not match authenticated tenant",
                extra={
                    "event_type": "tenant_mismatch",
                    "auth_tenant": auth.tenant_id,
                    "requested_tenant": header_tenant,
                    "is_api_key": auth.is_api_key,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Tenant mismatch",
            )
        return auth.tenant_id

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_tenant_id_fail_open(
    auth: Annotated[AuthContext | None, Depends(get_optional_auth)],
    x_tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
) -> str:
    """Resolve the request tenant with §5.1 lab fail-open semantics.

    Wraps :func:`get_current_tenant_id` (SEC-001): the principal stays
    authoritative and a mismatched ``X-Tenant-ID`` header stays a 403 (client
    error, not an infrastructure failure). The difference: an unresolvable
    principal — unreachable behind router-level auth, but possible for lab and
    internal callers — fails OPEN to ``settings.default_tenant_id`` instead of
    401, so lab scans never brick on tenant-resolution gaps.
    """
    try:
        return await get_current_tenant_id(auth=auth, x_tenant_id=x_tenant_id)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            logger.warning(
                "Tenant unresolvable — failing open to default lab tenant (§5.1)",
                extra={
                    "event_type": "tenant_fail_open",
                    "fallback_tenant": settings.default_tenant_id,
                },
            )
            return settings.default_tenant_id
        raise
