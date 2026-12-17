"""Redaction tests — plaintext secrets / PII never survive into a summary."""

from __future__ import annotations

import pytest
from src.intel.dark_web.redaction import (
    build_redacted_summary,
    classify_secret,
    extract_credential_meta,
    mask_email,
    redact_text,
)


def test_mask_email_keeps_domain_hides_local() -> None:
    assert mask_email("alice@example.com") == "a***@example.com"
    assert mask_email("a@example.com") == "a***@example.com"
    assert mask_email("not-an-email") == "not-an-email"


def test_combolist_password_is_dropped() -> None:
    out = redact_text("victim@example.com:SuperSecret123!")
    assert "SuperSecret123!" not in out
    assert "<redacted>" in out
    assert "example.com" in out  # domain preserved for the analyst


def test_assigned_secrets_redacted() -> None:
    for s in [
        "password=hunter2",
        "api_key: AKIAIOSFODNN7EXAMPLE",
        "Authorization: Bearer abcdef.ghijkl.mnopqr",
        "token=ghp_0123456789abcdef0123",
    ]:
        out = redact_text(s)
        assert "hunter2" not in out
        assert "AKIAIOSFODNN7EXAMPLE" not in out
        assert "abcdef.ghijkl.mnopqr" not in out
        assert "ghp_0123456789abcdef0123" not in out


def test_private_key_block_redacted() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAImportantSecret\n-----END RSA PRIVATE KEY-----"
    )
    out = redact_text(pem)
    assert "ImportantSecret" not in out
    assert "<redacted_private_key>" in out


def test_ssn_and_card_redacted() -> None:
    out = redact_text("SSN 123-45-6789 card 4111 1111 1111 1111")
    assert "123-45-6789" not in out
    assert "4111 1111 1111 1111" not in out


def test_build_summary_is_bounded_and_clean() -> None:
    raw = "combolist user@corp.com:Password1 " * 500
    summary = build_redacted_summary(raw, prefix="[breach_db]")
    assert "Password1" not in summary
    assert len(summary) <= 2000
    assert summary.startswith("[breach_db]")


# -- F3-E3: secret-form classification + credential meta extraction ----------


@pytest.mark.parametrize(
    ("secret", "expect_kind", "expect_algo"),
    [
        ("", "", ""),
        ("   ", "", ""),
        ("hunter2", "plaintext", ""),
        ("Correct Horse Battery", "plaintext", ""),
        ("$2b$12$abcdefghijklmnopqrstuv", "hashed", "bcrypt"),
        ("$2y$10$abcdefghijklmnopqrstuv", "hashed", "bcrypt"),
        ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA", "hashed", "argon2id"),
        ("$6$rounds=5000$salt$hashhashhash", "hashed", "sha512crypt"),
        ("5f4dcc3b5aa765d61d8327deb882cf99", "hashed", "md5"),  # 32 hex
        ("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", "hashed", "sha1"),  # 40 hex
        ("a" * 64, "hashed", "sha256"),
        ("a" * 128, "hashed", "sha512"),
        ("deadbeef", "plaintext", ""),  # 8 hex — not a digest length
    ],
)
def test_classify_secret(secret: str, expect_kind: str, expect_algo: str) -> None:
    kind, algo = classify_secret(secret)
    assert kind == expect_kind
    assert algo == expect_algo


def test_classify_secret_never_returns_the_value() -> None:
    # Contract: classify_secret returns metadata only — the value must not leak.
    kind, algo = classify_secret("$2b$12$supersecrethashvalue")
    assert "supersecrethashvalue" not in kind
    assert "supersecrethashvalue" not in algo


def test_extract_credential_meta_email_combo_plaintext() -> None:
    meta = extract_credential_meta("victim@corp.test:SuperSecret123!")
    assert meta["masked_identity"] == "v***@corp.test"
    assert meta["secret_kind"] == "plaintext"
    assert meta["algorithm"] == ""
    # No secret value anywhere in the meta.
    assert "SuperSecret123!" not in "".join(meta.values())


def test_extract_credential_meta_hashed_combo() -> None:
    meta = extract_credential_meta("bob@corp.test:5f4dcc3b5aa765d61d8327deb882cf99")
    assert meta["masked_identity"] == "b***@corp.test"
    assert meta["secret_kind"] == "hashed"
    assert meta["algorithm"] == "md5"


def test_extract_credential_meta_non_email_user_with_hash() -> None:
    # A non-email id is trusted ONLY when the secret is a recognised hash.
    meta = extract_credential_meta("admin:" + "a" * 64)
    assert meta["masked_identity"] == "a***"
    assert meta["secret_kind"] == "hashed"
    assert meta["algorithm"] == "sha256"


def test_extract_credential_meta_rejects_url_false_positive() -> None:
    # "http://host/path" must not be mistaken for a user:password combolist.
    meta = extract_credential_meta("see http://evil.example/leak for details")
    assert meta["masked_identity"] == ""
    assert meta["secret_kind"] == ""
    assert meta["algorithm"] == ""


def test_extract_credential_meta_bare_email_only() -> None:
    meta = extract_credential_meta("Account alice@example.com present in a breach.")
    assert meta["masked_identity"] == "a***@example.com"
    assert meta["secret_kind"] == ""
    assert meta["algorithm"] == ""


def test_extract_credential_meta_empty() -> None:
    assert extract_credential_meta("") == {
        "masked_identity": "",
        "secret_kind": "",
        "algorithm": "",
    }
