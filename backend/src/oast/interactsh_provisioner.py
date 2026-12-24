"""Interactsh-backed OAST token provisioner (PLAN 2026-12-22 §8.6 / E2d).

The upstream ``interactsh`` server (projectdiscovery/interactsh) correlates
callbacks with *registered correlation ids*:

* ``POST /register`` accepts ``{correlation-id, secret-key, public-key}``
  where the id is exactly ``CorrelationIdLengthDefault`` (20) characters
  from the xid alphabet ``0123456789abcdefghijklmnopqrstuv``;
* ``GET /poll?id=<cid>&secret=<secret>`` returns AES-CTR-encrypted
  interactions whose AES key is RSA-OAEP(SHA-256)-wrapped with the public
  key registered above;
* an interaction is correlated when the server slides a
  ``CorrelationIdLength + CorrelationIdNonceLength`` (20 + 13 = 33) char
  window out of the request — with ``-scan-everywhere`` out of ANY part
  (host labels, path, query, headers, body) — and keys storage on the
  first 20 characters (the 13-char nonce is dropped server-side).

Token layout used here (exact-name OAST host, no wildcard DNS required):

* ``correlation id`` — 20 xid chars; the poll/storage key;
* ``nonce`` — 13 zbase32 chars (``ybndrfg8ejkmcpqxot1uwisza345h769``);
* ``path_token`` — ``cid + nonce`` (33 chars) rendered into payload URLs
  (``https://{oast_host}/{canary}``);
* ``subdomain`` — the configured base domain itself (e.g.
  ``oast.argus.internal``): payloads resolve it through a static
  ``extra_hosts`` entry, and the 33-char token in the path carries the
  correlation (the server runs ``-scan-everywhere``);
* ``dns_label`` — the same 33-char label (RFC 1035 valid; reserved for a
  future wildcard-DNS / DNS-protocol backend).

One RSA-2048 keypair per provisioner process is reused for every token:
the server stores the public key per correlation id without uniqueness
constraints, so a single key serves all ids.
"""

from __future__ import annotations

import base64
import logging
import re
import secrets
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.oast.provisioner import (
    _DEFAULT_PURGE_GRACE,
    _DEFAULT_TTL,
    _DNS_DOMAIN_RE,
    _FAMILY_HINT_RE,
    _MAX_DNS_NAME_LEN,
    _MAX_TTL_SECONDS,
    _MIN_TTL_SECONDS,
    ClockFn,
    IdFactoryFn,
    OASTBackendKind,
    OASTProvisioningError,
    OASTToken,
    _utcnow,
)

_logger = logging.getLogger(__name__)

#: interactsh wire alphabets (``pkg/settings/default.go`` + xid/zbase32).
XID_ALPHABET: Final[str] = "0123456789abcdefghijklmnopqrstuv"
ZBASE32_ALPHABET: Final[str] = "ybndrfg8ejkmcpqxot1uwisza345h769"
#: ``settings.CorrelationIdLengthDefault``.
CORRELATION_ID_LENGTH: Final[int] = 20
#: ``settings.CorrelationIdNonceLengthDefault``.
NONCE_LENGTH: Final[int] = 13
#: ``settings.GetIdLength()`` — the interaction id the server correlates on.
INTERACTION_ID_LENGTH: Final[int] = CORRELATION_ID_LENGTH + NONCE_LENGTH

# Storage key the server derives from an interaction (uniqueID[:20]).
_CID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-v]{20}$")


def _random_string(alphabet: str, length: int) -> str:
    """Cryptographically random string over ``alphabet`` (secrets.choice)."""
    return "".join(secrets.choice(alphabet) for _ in range(length))


class _InteractshEntry:
    """Per-token registration material (kept out of the immutable token)."""

    __slots__ = ("token_id", "cid", "secret")

    def __init__(self, token_id: UUID, cid: str, secret: str) -> None:
        self.token_id = token_id
        self.cid = cid
        self.secret = secret


class InteractshOASTProvisioner:
    """Issues interactsh-compatible OAST tokens (backend ``INTERACTSH``).

    Thread-safe like :class:`~src.oast.provisioner.InternalOASTProvisioner`:
    every public method takes a process-wide lock. The RSA keypair is
    generated once at construction (or injected for tests) and shared by
    every token the instance issues.
    """

    backend: OASTBackendKind = OASTBackendKind.INTERACTSH

    def __init__(
        self,
        *,
        base_domain: str,
        clock: ClockFn | None = None,
        id_factory: IdFactoryFn | None = None,
        secret_factory: Callable[[], str] | None = None,
        rsa_private_key: rsa.RSAPrivateKey | None = None,
    ) -> None:
        normalized = base_domain.strip().rstrip(".").lower()
        if not _DNS_DOMAIN_RE.fullmatch(normalized):
            raise OASTProvisioningError(f"base_domain {base_domain!r} is not a valid DNS name")
        if len(normalized) > _MAX_DNS_NAME_LEN:
            raise OASTProvisioningError(
                f"base_domain {base_domain!r} exceeds the DNS name length limit"
            )
        self._base_domain = normalized
        self._clock = clock or _utcnow
        self._id_factory = id_factory or uuid4
        self._secret_factory = secret_factory or (lambda: secrets.token_hex(16))
        self._lock = threading.Lock()
        self._tokens: dict[UUID, OASTToken] = {}
        self._revoked: set[UUID] = set()
        self._by_cid: dict[str, _InteractshEntry] = {}
        self._cid_by_token: dict[UUID, str] = {}
        self._private_key = rsa_private_key or rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self._public_key_pem = (
            self._private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )
        # Wire format for interactsh /register: BARE base64 of the DER/SPKI
        # key. The server base64-decodes the field and PEM armor ("-----"
        # prefix) fails with "illegal base64 data at input byte 0" (verified
        # against live v1.4.1: register 400 with PEM, the exact server error).
        self._public_key_b64 = base64.b64encode(
            self._private_key.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")

    # -- interactsh material -------------------------------------------

    @property
    def public_key_pem(self) -> str:
        """PEM (SPKI) public key registered for every issued token."""
        return self._public_key_pem

    @property
    def public_key_b64(self) -> str:
        """Bare base64 (DER/SPKI) public key — the /register wire format."""
        return self._public_key_b64

    @property
    def rsa_private_key(self) -> rsa.RSAPrivateKey:
        """Private key used to unwrap poll responses (listener side)."""
        return self._private_key

    # -- issuance -------------------------------------------------------

    def issue(
        self,
        *,
        tenant_id: UUID,
        scan_id: UUID,
        validation_job_id: UUID | None = None,
        family: str | None = None,
        ttl: timedelta = _DEFAULT_TTL,
    ) -> OASTToken:
        ttl_seconds = int(ttl.total_seconds())
        if ttl_seconds < _MIN_TTL_SECONDS or ttl_seconds > _MAX_TTL_SECONDS:
            raise OASTProvisioningError(
                f"ttl {ttl_seconds}s outside [{_MIN_TTL_SECONDS}, {_MAX_TTL_SECONDS}]s"
            )
        if family is not None and not _FAMILY_HINT_RE.fullmatch(family):
            raise OASTProvisioningError(f"family hint {family!r} must be snake_case [a-z0-9_]")
        token_id = self._id_factory()
        cid = _random_string(XID_ALPHABET, CORRELATION_ID_LENGTH)
        nonce = _random_string(ZBASE32_ALPHABET, NONCE_LENGTH)
        interaction_id = cid + nonce  # 33 chars = interactsh GetIdLength()
        secret = self._secret_factory()
        now = self._clock()
        token = OASTToken(
            id=token_id,
            tenant_id=tenant_id,
            scan_id=scan_id,
            validation_job_id=validation_job_id,
            # Exact-name host: the 33-char interaction id rides in the URL
            # PATH (server runs -scan-everywhere), so no wildcard DNS is
            # needed — payloads resolve ``subdomain`` via extra_hosts.
            subdomain=self._base_domain,
            path_token=interaction_id,
            dns_label=interaction_id,
            backend=self.backend,
            created_at=now,
            expires_at=now + ttl,
            reserved_for_family=family,
        )
        with self._lock:
            if token_id in self._tokens:
                raise OASTProvisioningError(f"token id collision detected for {token_id}")
            if cid in self._by_cid:
                # 20-char random collision — astronomically unlikely; treated
                # as a hard failure rather than silently overwriting.
                raise OASTProvisioningError(f"correlation id collision detected for {cid}")
            self._tokens[token_id] = token
            self._by_cid[cid] = _InteractshEntry(token_id=token_id, cid=cid, secret=secret)
            self._cid_by_token[token_id] = cid
        _logger.info(
            "oast.interactsh_token_issued",
            extra={
                "tenant_id": str(tenant_id),
                "scan_id": str(scan_id),
                "family": family,
                "correlation_id": cid,
            },
        )
        return token

    # -- lifecycle ------------------------------------------------------

    def revoke(self, token_id: UUID) -> None:
        with self._lock:
            self._revoked.add(token_id)
        _logger.info(
            "oast.token.revoked",
            extra={"token_id": str(token_id), "backend": self.backend.value},
        )

    def is_active(self, token_id: UUID) -> bool:
        now = self._clock()
        with self._lock:
            token = self._tokens.get(token_id)
            return token is not None and token_id not in self._revoked and token.is_active_at(now)

    def get(self, token_id: UUID) -> OASTToken | None:
        with self._lock:
            return self._tokens.get(token_id)

    def list_active(self) -> Iterator[OASTToken]:
        now = self._clock()
        with self._lock:
            revoked = set(self._revoked)
            tokens = [
                token
                for token in self._tokens.values()
                if token.id not in revoked and token.is_active_at(now)
            ]
        return iter(sorted(tokens, key=lambda token: token.created_at))

    def purge_expired(
        self,
        *,
        before: datetime | None = None,
        grace: timedelta = _DEFAULT_PURGE_GRACE,
    ) -> int:
        """Evict expired tokens (and their registration entries).

        Mirrors :meth:`InternalOASTProvisioner.purge_expired`: tokens whose
        ``expires_at + grace`` is older than ``before`` are removed; late
        callbacks for them stop correlating.
        """
        reference = before or self._clock()
        evicted: list[UUID] = []
        with self._lock:
            for token_id, token in self._tokens.items():
                if token.expires_at + grace < reference:
                    evicted.append(token_id)
            for token_id in evicted:
                self._tokens.pop(token_id, None)
                self._revoked.discard(token_id)
                cid = self._cid_by_token.pop(token_id, None)
                if cid is not None:
                    self._by_cid.pop(cid, None)
        if evicted:
            _logger.info(
                "oast.tokens.purged",
                extra={"count": len(evicted), "backend": self.backend.value},
            )
        return len(evicted)

    # -- interactsh lookups (listener side) -----------------------------

    def entry_for_cid(self, cid: str) -> _InteractshEntry | None:
        if not _CID_RE.fullmatch(cid or ""):
            return None
        with self._lock:
            return self._by_cid.get(cid)

    def entry_for_token(self, token_id: UUID) -> _InteractshEntry | None:
        with self._lock:
            cid = self._cid_by_token.get(token_id)
            return self._by_cid.get(cid) if cid is not None else None

    def token_for_cid(self, cid: str) -> OASTToken | None:
        with self._lock:
            entry = self._by_cid.get(cid)
            return self._tokens.get(entry.token_id) if entry is not None else None

    def active_cids(self) -> list[str]:
        """Correlation ids of tokens that are not revoked/expired."""
        now = self._clock()
        with self._lock:
            revoked = set(self._revoked)
            out: list[str] = []
            for cid, entry in self._by_cid.items():
                token = self._tokens.get(entry.token_id)
                if token is None or entry.token_id in revoked or not token.is_active_at(now):
                    continue
                out.append(cid)
        return sorted(out)


__all__ = [
    "CORRELATION_ID_LENGTH",
    "INTERACTION_ID_LENGTH",
    "InteractshOASTProvisioner",
    "NONCE_LENGTH",
    "XID_ALPHABET",
    "ZBASE32_ALPHABET",
]
