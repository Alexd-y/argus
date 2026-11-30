"""Admin integrations/credentials API (admin /admin/system).

Enter, store (encrypted), test, and balance-check every external resource ARGUS
can use. Saved keys hot-apply (resolver patches ``os.environ`` + Redis version
bump) so they take effect with no restart. All writes + live probes require a
fresh-MFA admin session; reads require an admin session.
"""
from __future__ import annotations

import os

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth.admin_dependencies import require_admin, require_admin_mfa_passed
from src.auth.admin_sessions import SessionPrincipal
from src.core.config import settings
from src.core.observability import user_id_hash
from src.db.models import AuditLog, gen_uuid
from src.db.session import get_db
from src.integrations import catalog, probes, secret_resolver, secret_store

router = APIRouter(prefix="/admin/integrations", tags=["admin", "integrations"])

_KNOWN_ENV = set(catalog.all_env_names())


def _require_super_admin_session(request: Request) -> SessionPrincipal:
    """Platform secrets are super-admin only, and ONLY via a real admin session.

    The role is taken from the authenticated ``SessionPrincipal`` (set by
    ``require_admin``), never from a client-supplied ``X-Admin-Role`` header. A
    legacy ``X-Admin-Key`` request (no session principal, MFA degrades to no-op)
    is rejected — it must not reach the secret store.
    """
    principal = getattr(request.state, "admin_session", None)
    if not isinstance(principal, SessionPrincipal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="super-admin session required"
        )
    if principal.role != "super-admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="super-admin required")
    return principal


async def _super_admin_read(
    request: Request, _: None = Depends(require_admin)
) -> SessionPrincipal:
    return _require_super_admin_session(request)


async def _super_admin_write(
    request: Request, _: None = Depends(require_admin_mfa_passed)
) -> SessionPrincipal:
    return _require_super_admin_session(request)


def _emit_audit(db: AsyncSession, *, subject: str, action: str, key_name: str) -> None:
    db.add(
        AuditLog(
            id=gen_uuid(),
            tenant_id=settings.default_tenant_id,
            user_id=None,
            action=action,
            resource_type="integration_credential",
            resource_id=key_name,
            details={"operator_user_id_hash": user_id_hash(subject)},
            ip_address=None,
        )
    )


# --------------------------------------------------------------------------- #
# Response models                                                             #
# --------------------------------------------------------------------------- #
class FieldStatus(BaseModel):
    env_name: str
    label: str
    secret: bool
    is_set: bool
    source: str  # "db" | "env" | "unset"
    last4: str = ""
    value: str = ""  # populated for non-secret fields only (e.g. URLs)
    enabled: bool = True


class ResourceStatus(BaseModel):
    id: str
    title: str
    group: str
    fields: list[FieldStatus]
    can_test: bool
    can_balance: bool
    note: str = ""


class CatalogOut(BaseModel):
    groups: list[str]
    resources: list[ResourceStatus]


class SaveIn(BaseModel):
    value: str = Field(min_length=1)


class SaveOut(BaseModel):
    ok: bool
    key_name: str
    last4: str


class DeleteOut(BaseModel):
    ok: bool
    removed: bool


class ProbeOut(BaseModel):
    ok: bool
    status: str
    detail: str
    latency_ms: int | None = None


class BalanceOut(BaseModel):
    available: bool
    label: str
    value: str
    detail: str = ""


# --------------------------------------------------------------------------- #
# Endpoints                                                                   #
# --------------------------------------------------------------------------- #
@router.get("/catalog", response_model=CatalogOut)
async def get_catalog(
    _: SessionPrincipal = Depends(_super_admin_read),
    db: AsyncSession = Depends(get_db),
) -> CatalogOut:
    """The full resource catalog with per-field status (no cleartext secrets)."""
    metas = {m.key_name: m for m in await secret_store.list_meta(db)}
    resources: list[ResourceStatus] = []
    for spec in catalog.CATALOG:
        fields: list[FieldStatus] = []
        for f in spec.fields:
            meta = metas.get(f.env_name)
            effective = secret_resolver.resolve(f.env_name)
            if meta is not None:
                source = "db"
            elif os.environ.get(f.env_name):
                source = "env"
            else:
                source = "unset"
            is_set = bool(effective)
            fields.append(
                FieldStatus(
                    env_name=f.env_name,
                    label=f.label,
                    secret=f.secret,
                    is_set=is_set,
                    source=source,
                    last4=(effective[-4:] if (f.secret and effective) else ""),
                    value=("" if f.secret else (effective or "")),
                    enabled=(meta.enabled if meta else True),
                )
            )
        resources.append(
            ResourceStatus(
                id=spec.id,
                title=spec.title,
                group=spec.group,
                fields=fields,
                can_test=spec.test is not None,
                can_balance=spec.balance is not None,
                note=spec.note,
            )
        )
    return CatalogOut(groups=catalog.groups(), resources=resources)


@router.put("/credentials/{key_name}", response_model=SaveOut)
async def save_credential(
    key_name: str,
    body: SaveIn,
    principal: SessionPrincipal = Depends(_super_admin_write),
    db: AsyncSession = Depends(get_db),
) -> SaveOut:
    """Store an encrypted credential and hot-apply it (no restart)."""
    if key_name not in _KNOWN_ENV:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown credential key")
    value = body.value.strip()
    if not value:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="empty value")
    _emit_audit(db, subject=principal.subject, action="integration.credential.saved",
                key_name=key_name)
    await secret_store.set_value(db, key_name, value, updated_by=principal.subject[:256])
    await secret_resolver.refresh_from_db(db, force=True)
    secret_resolver.bump_version()
    return SaveOut(ok=True, key_name=key_name, last4=value[-4:])


@router.delete("/credentials/{key_name}", response_model=DeleteOut)
async def delete_credential(
    key_name: str,
    principal: SessionPrincipal = Depends(_super_admin_write),
    db: AsyncSession = Depends(get_db),
) -> DeleteOut:
    """Delete a stored credential; the runtime reverts to the ``.env`` value."""
    if key_name not in _KNOWN_ENV:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown credential key")
    _emit_audit(db, subject=principal.subject, action="integration.credential.deleted",
                key_name=key_name)
    removed = await secret_store.delete(db, key_name)
    await secret_resolver.refresh_from_db(db, force=True)
    secret_resolver.bump_version()
    return DeleteOut(ok=True, removed=removed)


def _resolve_creds(spec: catalog.ResourceSpec) -> dict[str, str]:
    creds: dict[str, str] = {}
    for f in spec.fields:
        value = secret_resolver.resolve(f.env_name)
        if value:
            creds[f.env_name] = value
    return creds


@router.post("/{resource_id}/test", response_model=ProbeOut)
async def test_connection(
    resource_id: str,
    _: SessionPrincipal = Depends(_super_admin_write),
    db: AsyncSession = Depends(get_db),
) -> ProbeOut:
    """Run a live connection probe for the resource using its stored/env creds."""
    spec = catalog.by_id(resource_id)
    if spec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown resource")
    await secret_resolver.refresh_from_db(db, force=True)
    result = await probes.test_connection(spec, _resolve_creds(spec))
    return ProbeOut(ok=result.ok, status=result.status, detail=result.detail,
                    latency_ms=result.latency_ms)


@router.post("/{resource_id}/balance", response_model=BalanceOut)
async def check_balance(
    resource_id: str,
    _: SessionPrincipal = Depends(_super_admin_write),
    db: AsyncSession = Depends(get_db),
) -> BalanceOut:
    """Check account balance / remaining limit, where the provider exposes it."""
    spec = catalog.by_id(resource_id)
    if spec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown resource")
    if spec.balance is None:
        return BalanceOut(available=False, label="balance", value="?",
                          detail="no balance API for this resource")
    await secret_resolver.refresh_from_db(db, force=True)
    result = await probes.check_balance(spec, _resolve_creds(spec))
    if result is None:
        return BalanceOut(available=False, label="balance", value="?", detail="unavailable")
    return BalanceOut(available=result.available, label=result.label, value=result.value,
                      detail=result.detail)


__all__ = ["router"]
