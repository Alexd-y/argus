"""JWT auth — access token validation, optional API key."""

import hmac
import os
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt  # type: ignore[import-untyped]

from src.core.config import settings

bearer_scheme = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class AuthContext:
    """Authenticated context — user_id, tenant_id, optional role.

    ``role`` is the optional RBAC/ABAC role string (see
    :class:`src.auth.abac.Role`). It is populated from the JWT ``role`` claim
    when present; standard user tokens do not carry one yet, so it defaults to
    ``None`` and the ABAC advisory dependency falls back to
    ``settings.abac_default_role``.

    ``mfa_verified`` reflects whether the presented credential proved a
    second factor. It is derived from the token's ``amr`` (RFC 8176
    authentication-method references) or a boolean ``mfa`` claim. Standard
    single-factor tokens and API keys leave it ``False`` so the ABAC engine's
    MFA-required branch is driven by a *real* signal instead of a hardcoded
    assumption (F-M05 follow-up).
    """

    def __init__(
        self,
        user_id: str,
        tenant_id: str,
        is_api_key: bool = False,
        role: str | None = None,
        mfa_verified: bool = False,
    ):
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.is_api_key = is_api_key
        self.role = role
        self.mfa_verified = mfa_verified


# RFC 8176 authentication-method reference values that denote a second factor.
_MFA_AMR_VALUES = {"mfa", "otp", "totp", "hwk", "swk", "sms", "pin", "fido", "webauthn"}


def _claim_proves_mfa(payload: dict) -> bool:
    """Decide whether a decoded JWT payload proves multi-factor authentication.

    Honours a boolean ``mfa`` claim and the standard ``amr`` list (RFC 8176).
    Anything else — including a missing claim — is treated as single-factor,
    so the ABAC MFA gate fails closed rather than on an assumption.
    """
    if payload.get("mfa") is True:
        return True
    amr = payload.get("amr")
    if isinstance(amr, (list, tuple)):
        return any(str(method).strip().lower() in _MFA_AMR_VALUES for method in amr)
    return False


def _decode_jwt(token: str) -> dict | None:
    """Decode and validate JWT. Returns payload or None."""
    if not settings.jwt_secret:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        return payload
    except JWTError:
        return None


def _configured_api_keys() -> dict[str, str]:
    """Allowlisted service API keys → {key: tenant_id} mapping.

    Format: ``ARGUS_API_KEYS=key1,key2:tenant_uuid,key3``

    * Plain key → bound to ``default_tenant_id`` (backward compat).
    * ``key:tenant_uuid`` → bound to that tenant.
    * ``X-Tenant-ID`` header is rejected when it disagrees with the bound
      tenant (enforced by :func:`src.core.tenant.get_current_tenant_id`).

    Checks ``settings.api_keys`` first, then ``ARGUS_API_KEYS`` env fallback.
    """
    raw_entries: set[str] = set()
    for k in settings.api_keys:
        if k and k.strip():
            raw_entries.add(k.strip())
    if not raw_entries:
        raw = os.environ.get("ARGUS_API_KEYS") or ""
        raw_entries = {k.strip() for k in raw.split(",") if k.strip()}

    result: dict[str, str] = {}
    for entry in raw_entries:
        parts = entry.rsplit(":", 1)
        if len(parts) == 2 and parts[1].strip():
            key = parts[0].strip()
            tenant_id = parts[1].strip()
        else:
            key = entry.strip()
            tenant_id = settings.default_tenant_id
        if key:
            result[key] = tenant_id
    return result


def _match_api_key(candidate: str) -> AuthContext | None:
    """Resolve *candidate* against the configured API keys, comparing in constant time."""
    if not candidate:
        return None
    probe = candidate.encode("utf-8")

    for known_key, tenant_id in _configured_api_keys().items():
        if hmac.compare_digest(probe, known_key.encode("utf-8")):
            return AuthContext(
                user_id="api-key",
                tenant_id=tenant_id,
                is_api_key=True,
            )

    admin_key = settings.admin_api_key
    if admin_key and hmac.compare_digest(probe, admin_key.encode("utf-8")):
        return AuthContext(
            user_id="admin",
            tenant_id=settings.default_tenant_id,
            is_api_key=True,
        )

    return None


async def get_optional_auth(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    api_key: Annotated[str | None, Depends(api_key_header)],
) -> AuthContext | None:
    """
    Optional auth — returns AuthContext if valid token/API key, else None.
    Use for endpoints that work both with and without auth.
    """
    if credentials and credentials.scheme == "Bearer":
        token = credentials.credentials
        payload = _decode_jwt(token)
        if payload and payload.get("type") == "access":
            sub = payload.get("sub")
            tenant_id = payload.get("tenant_id")
            if sub and tenant_id:
                claimed_role = payload.get("role")
                role = claimed_role if isinstance(claimed_role, str) and claimed_role else None
                return AuthContext(
                    user_id=sub,
                    tenant_id=tenant_id,
                    is_api_key=False,
                    role=role,
                    mfa_verified=_claim_proves_mfa(payload),
                )

        # Service clients (e2e harness, nginx gateway) are documented to send
        # their provisioned API key via Authorization: Bearer. The key must
        # still be in the configured allowlist to be accepted.
        bearer_key_auth = _match_api_key(token)
        if bearer_key_auth is not None:
            return bearer_key_auth

    if api_key:
        return _match_api_key(api_key)

    return None


async def get_required_auth(
    auth: Annotated[AuthContext | None, Depends(get_optional_auth)],
) -> AuthContext:
    """Required auth — 401 if not authenticated."""
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return auth


def create_access_token(user_id: str, tenant_id: str) -> str:
    """Create JWT access token."""
    if not settings.jwt_secret:
        raise ValueError("JWT_SECRET not configured")
    now = int(datetime.now(UTC).timestamp())
    expiry_minutes = 15
    if settings.jwt_expiry.endswith("m"):
        expiry_minutes = int(settings.jwt_expiry[:-1])
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + expiry_minutes * 60,
        "type": "access",
    }
    return jwt.encode(
        payload,
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
