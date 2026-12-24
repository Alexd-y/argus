"""Unit tests for the interactsh OAST provisioner (E2d, PLAN §8.6).

Covers the interactsh wire format (20-char xid correlation id + 13-char
zbase32 nonce = 33-char interaction id), token lifecycle, the per-process
RSA keypair, and the cid↔token lookups the listener relies on.
"""

from __future__ import annotations

import re
from datetime import timedelta
from uuid import UUID

import pytest
from cryptography.hazmat.primitives import serialization
from src.oast.interactsh_provisioner import (
    CORRELATION_ID_LENGTH,
    INTERACTION_ID_LENGTH,
    NONCE_LENGTH,
    XID_ALPHABET,
    ZBASE32_ALPHABET,
    InteractshOASTProvisioner,
)
from src.oast.provisioner import OASTBackendKind, OASTProvisioningError

TENANT = UUID("00000000-0000-0000-0000-000000000001")
SCAN = UUID("00000000-0000-0000-0000-000000000002")
_BASE = "oast.argus.internal"


def _prov(base_domain: str = _BASE) -> InteractshOASTProvisioner:
    return InteractshOASTProvisioner(base_domain=base_domain)


class TestIssue:
    def test_token_format_is_interactsh_compatible(self):
        prov = _prov()
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN, family="xxe_oast_safe")
        assert token.backend is OASTBackendKind.INTERACTSH
        # path_token = cid(20, xid) + nonce(13, zbase32) = 33 chars
        assert len(token.path_token) == INTERACTION_ID_LENGTH
        cid = token.path_token[:CORRELATION_ID_LENGTH]
        nonce = token.path_token[CORRELATION_ID_LENGTH:]
        assert re.fullmatch(rf"[{XID_ALPHABET}]{{{CORRELATION_ID_LENGTH}}}", cid)
        assert re.fullmatch(rf"[{ZBASE32_ALPHABET}]{{{NONCE_LENGTH}}}", nonce)
        # exact-name host: subdomain is the base domain; the interaction id
        # rides in the URL path (server runs -scan-everywhere).
        assert token.subdomain == _BASE
        assert token.dns_label == token.path_token
        assert token.reserved_for_family == "xxe_oast_safe"

    def test_issue_validates_family_hint(self):
        prov = _prov()
        with pytest.raises(OASTProvisioningError):
            prov.issue(tenant_id=TENANT, scan_id=SCAN, family="Not Snake")

    def test_issue_validates_ttl_bounds(self):
        prov = _prov()
        with pytest.raises(OASTProvisioningError):
            prov.issue(tenant_id=TENANT, scan_id=SCAN, ttl=timedelta(seconds=1))
        with pytest.raises(OASTProvisioningError):
            prov.issue(tenant_id=TENANT, scan_id=SCAN, ttl=timedelta(hours=100))

    def test_base_domain_validation(self):
        with pytest.raises(OASTProvisioningError):
            InteractshOASTProvisioner(base_domain="not a domain!")

    def test_cids_are_unique_across_issues(self):
        prov = _prov()
        ids = {prov.issue(tenant_id=TENANT, scan_id=SCAN).path_token for _ in range(8)}
        assert len(ids) == 8

    def test_public_key_pem_is_rsa_spki(self):
        prov = _prov()
        pem = prov.public_key_pem
        assert pem.startswith("-----BEGIN PUBLIC KEY-----")
        key = serialization.load_pem_public_key(pem.encode())
        assert key.key_size == 2048

    def test_public_key_b64_is_pem_body_wire_format(self):
        import base64

        prov = _prov()
        # interactsh /register expects bare base64(DER/SPKI); PEM armor fails
        # server-side with "illegal base64 data at input byte 0".
        pem_body = "".join(prov.public_key_pem.splitlines()[1:-1])
        assert prov.public_key_b64 == pem_body
        der = base64.b64decode(prov.public_key_b64, validate=True)
        assert serialization.load_der_public_key(der).key_size == 2048

    def test_one_keypair_served_to_every_token(self):
        prov = _prov()
        first = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        second = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        # distinct secrets per token, but a single shared RSA keypair
        assert prov.entry_for_token(first.id).secret != prov.entry_for_token(second.id).secret
        assert prov.entry_for_token(first.id) is not None
        assert prov.entry_for_token(second.id) is not None


class TestLifecycle:
    def test_revoke_is_active_and_get(self):
        prov = _prov()
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        assert prov.is_active(token.id)
        assert prov.get(token.id) is token
        prov.revoke(token.id)
        assert not prov.is_active(token.id)
        # ``get`` still resolves revoked tokens (mirrors the internal store)
        assert prov.get(token.id) is token

    def test_list_active_excludes_revoked_and_expired(self, fixed_clock):
        prov = InteractshOASTProvisioner(
            base_domain=_BASE,
            clock=fixed_clock,
        )
        alive = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        doomed = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        prov.revoke(doomed.id)
        active = list(prov.list_active())
        assert [t.id for t in active] == [alive.id]

    def test_purge_expired_removes_tokens_and_entries(self):
        prov = _prov()
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN, ttl=timedelta(minutes=5))
        entry = prov.entry_for_token(token.id)
        assert entry is not None
        cutoff = token.expires_at + timedelta(minutes=10)
        assert prov.purge_expired(before=cutoff) == 1
        assert prov.get(token.id) is None
        assert prov.entry_for_cid(entry.cid) is None
        assert prov.purge_expired(before=cutoff) == 0


class TestListenerLookups:
    def test_entry_and_token_by_cid(self):
        prov = _prov()
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        assert entry is not None
        assert prov.entry_for_cid(entry.cid) is entry
        assert prov.token_for_cid(entry.cid).id == token.id

    def test_unknown_cid_rejected(self):
        prov = _prov()
        assert prov.entry_for_cid("0" * CORRELATION_ID_LENGTH) is None
        # wrong alphabet / wrong length → not a valid cid
        assert prov.entry_for_cid("0" * (CORRELATION_ID_LENGTH - 1)) is None
        assert prov.entry_for_cid("w" * CORRELATION_ID_LENGTH) is None  # 'w' not in xid
        assert prov.token_for_cid("0" * CORRELATION_ID_LENGTH) is None

    def test_active_cids_tracks_lifecycle(self):
        prov = _prov()
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        assert prov.active_cids() == [entry.cid]
        prov.revoke(token.id)
        assert prov.active_cids() == []
