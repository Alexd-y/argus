"""Fernet at-rest encryption for integration credentials (admin /admin/system).

Discipline mirrors :mod:`src.auth._mfa_crypto` (admin TOTP secrets):

* **Authenticated encryption** — Fernet = AES-128-CBC + HMAC-SHA256; a tampered
  token fails HMAC → :class:`SecretCryptoError` (fail-closed, never silently
  treated as "no value").
* **Key material never logged** — errors carry a stable code + generic shape only.
* **Key source** — an explicit ``ARGUS_SECRETS_KEK`` (CSV of url-safe base64 Fernet
  keys, NEWEST FIRST → :class:`MultiFernet`, rotation-safe) when set; otherwise the
  key is DERIVED from ``JWT_SECRET`` via HKDF-SHA256 with a fixed info label. The
  derivation means a stock deployment needs no new required secret and stored
  credentials survive restarts (JWT_SECRET is stable in prod). If both are empty,
  encryption refuses to run (:class:`SecretCryptoError`).

Rotation: prepend a fresh ``Fernet.generate_key()`` to ``ARGUS_SECRETS_KEK`` (keep
newest-first). Old tokens keep decrypting; new writes use the newest key.
"""
from __future__ import annotations

import base64
import logging
from typing import Final

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.core.config import settings

logger = logging.getLogger(__name__)

_HKDF_INFO: Final[bytes] = b"argus.integration.secrets.v1"
_CACHED: MultiFernet | None = None


class SecretCryptoError(Exception):
    """Any encrypt/decrypt failure in the integration-secret crypto layer.

    ``str()`` never contains key material or plaintext — only a stable code.
    """


def reset_cache() -> None:
    """Drop the cached :class:`MultiFernet` (tests + after a key rotation)."""
    global _CACHED
    _CACHED = None


def _derive_fernet_key_from_jwt(jwt_secret: str) -> bytes:
    """HKDF-SHA256(JWT_SECRET) → a url-safe base64 Fernet key (44 bytes)."""
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_HKDF_INFO,
    ).derive(jwt_secret.encode("utf-8"))
    return base64.urlsafe_b64encode(derived)


def _load_keyring() -> list[Fernet]:
    """Explicit ``ARGUS_SECRETS_KEK`` (newest-first) else HKDF-from-JWT_SECRET."""
    explicit = (settings.argus_secrets_kek or "").strip()
    if explicit:
        keys: list[Fernet] = []
        for idx, raw in enumerate(k.strip() for k in explicit.split(",") if k.strip()):
            try:
                keys.append(Fernet(raw.encode("ascii")))
            except (ValueError, TypeError):
                logger.error(
                    "integration_secrets_kek_invalid_entry",
                    extra={
                        "event": "argus.integrations.crypto.kek_invalid_entry",
                        "key_index": idx,
                    },
                )
                raise SecretCryptoError("integration_secrets_kek_invalid_entry") from None
        if keys:
            return keys

    jwt_secret = (settings.jwt_secret or "").strip()
    if not jwt_secret:
        logger.error(
            "integration_secrets_no_key_material",
            extra={"event": "argus.integrations.crypto.no_key_material"},
        )
        raise SecretCryptoError("integration_secrets_no_key_material")
    return [Fernet(_derive_fernet_key_from_jwt(jwt_secret))]


def _build_multifernet() -> MultiFernet:
    global _CACHED
    if _CACHED is None:
        _CACHED = MultiFernet(_load_keyring())
    return _CACHED


def encrypt(plaintext: str) -> str:
    """Encrypt ``plaintext`` with the primary key; returns a url-safe token str.

    Refuses empty/whitespace input — an empty stored credential would silently
    disable the integration it stands for.
    """
    if not plaintext or not plaintext.strip():
        raise ValueError("refuse to encrypt empty integration secret")
    try:
        return _build_multifernet().encrypt(plaintext.encode("utf-8")).decode("ascii")
    except SecretCryptoError:
        raise
    except Exception:
        logger.error(
            "integration_secret_encrypt_failed",
            extra={"event": "argus.integrations.crypto.encrypt_failed"},
        )
        raise SecretCryptoError("integration_secret_encrypt_failed") from None


def decrypt(token: str) -> str:
    """Decrypt ``token`` (any key in the ring). Fail-closed on tamper/unknown key."""
    if not token:
        raise SecretCryptoError("integration_secret_decrypt_empty_input")
    try:
        return _build_multifernet().decrypt(token.encode("ascii")).decode("utf-8")
    except SecretCryptoError:
        raise
    except InvalidToken:
        logger.warning(
            "integration_secret_decrypt_invalid_token",
            extra={"event": "argus.integrations.crypto.decrypt_invalid_token"},
        )
        raise SecretCryptoError("integration_secret_decrypt_invalid_token") from None
    except Exception:
        logger.error(
            "integration_secret_decrypt_failed",
            extra={"event": "argus.integrations.crypto.decrypt_failed"},
        )
        raise SecretCryptoError("integration_secret_decrypt_failed") from None


__all__ = ["SecretCryptoError", "decrypt", "encrypt", "reset_cache"]
