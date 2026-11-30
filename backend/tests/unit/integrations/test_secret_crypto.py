"""Fernet at-rest encryption for integration credentials (admin /admin/system).

Mirrors the admin-MFA crypto discipline (src/auth/_mfa_crypto.py): authenticated
encryption, fail-closed on tamper, key material never logged. The KEK is an
explicit ``ARGUS_SECRETS_KEK`` (CSV, newest-first, MultiFernet) when set, else it
is DERIVED from ``JWT_SECRET`` via HKDF-SHA256 so a stock deployment needs no new
required secret and credentials survive restarts (JWT_SECRET is stable in prod).
"""
from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from src.core.config import settings
from src.integrations import secret_crypto


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    secret_crypto.reset_cache()
    yield
    secret_crypto.reset_cache()


def test_roundtrip_with_explicit_kek(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    token = secret_crypto.encrypt("sk-secret-value-123")
    assert token != "sk-secret-value-123"
    assert secret_crypto.decrypt(token) == "sk-secret-value-123"


def test_same_plaintext_yields_different_ciphertext(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    assert secret_crypto.encrypt("x") != secret_crypto.encrypt("x")


def test_tampered_ciphertext_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    token = secret_crypto.encrypt("value")
    tampered = token[:-4] + ("AAAA" if token[-4:] != "AAAA" else "BBBB")
    with pytest.raises(secret_crypto.SecretCryptoError):
        secret_crypto.decrypt(tampered)


def test_refuses_empty_plaintext(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", Fernet.generate_key().decode())
    with pytest.raises(ValueError):
        secret_crypto.encrypt("")


def test_derives_stable_key_from_jwt_secret_when_no_explicit_kek(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No explicit KEK → derive from JWT_SECRET; the same secret must decrypt.
    monkeypatch.setattr(settings, "argus_secrets_kek", "")
    monkeypatch.setattr(settings, "jwt_secret", "a-stable-prod-jwt-secret-value-xyz")
    token = secret_crypto.encrypt("api-key-abc")
    secret_crypto.reset_cache()  # force a fresh build from the same JWT_SECRET
    assert secret_crypto.decrypt(token) == "api-key-abc"


def test_key_rotation_old_token_still_decrypts(monkeypatch: pytest.MonkeyPatch) -> None:
    old = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "argus_secrets_kek", old)
    token = secret_crypto.encrypt("rotate-me")
    # Prepend a new key (newest-first); old key remains in the ring → still decrypts.
    new = Fernet.generate_key().decode()
    secret_crypto.reset_cache()
    monkeypatch.setattr(settings, "argus_secrets_kek", f"{new},{old}")
    secret_crypto.reset_cache()
    assert secret_crypto.decrypt(token) == "rotate-me"


def test_missing_all_key_material_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "argus_secrets_kek", "")
    monkeypatch.setattr(settings, "jwt_secret", "")
    with pytest.raises(secret_crypto.SecretCryptoError):
        secret_crypto.encrypt("value")
