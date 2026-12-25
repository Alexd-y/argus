"""Unit tests for the interactsh listener (E2d, PLAN §8.6).

Covers register (payload shape + soft failure), poll → decrypt (RSA-OAEP
(SHA-256) wrapped AES key + AES-CTR body), interaction→OASTInteraction
mapping, kind mapping, and unmatched-cid handling. HTTPX is faked at the
module level; the crypto is real (test-generated RSA keypair).
"""

from __future__ import annotations

import base64
import json
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from src.oast.correlator import InteractionKind, OASTCorrelator
from src.oast.interactsh_listener import (
    InteractshListener,
    _interaction_kind,
    _parse_timestamp,
    decode_interaction,
)
from src.oast.interactsh_provisioner import InteractshOASTProvisioner

TENANT = UUID(int=1)
SCAN = UUID(int=2)
_BASE = "oast.argus.internal"
_SERVER = "http://interactsh:8080"


def _encrypt_interaction(private_key: Any, interaction: dict[str, Any]) -> tuple[str, str]:
    """Mirror the interactsh server encoding for one interaction item."""
    aes_key = b"0" * 32
    wrapped = private_key.public_key().encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    iv = b"1" * 16
    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
    body = encryptor.update(json.dumps(interaction).encode()) + encryptor.finalize()
    return base64.b64encode(wrapped).decode(), base64.b64encode(iv + body).decode()


def _http_interaction(unique_id: str) -> dict[str, Any]:
    return {
        "protocol": "http",
        "unique-id": unique_id,
        "full-id": f"{_BASE}/{unique_id}",
        "raw-request": f"GET /{unique_id} HTTP/1.1\r\nHost: {_BASE}\r\n\r\n",
        "remote-address": "172.30.90.20",
        "timestamp": "2026-12-24T14:00:00.123456789Z",
    }


class _FakeResponse:
    def __init__(self, payload: dict[str, Any] | None = None):
        self._payload = payload or {}

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


@pytest.fixture()
def stack(monkeypatch):
    """Provisioner + correlator + listener with faked httpx post/get."""
    prov = InteractshOASTProvisioner(base_domain=_BASE)
    corr = OASTCorrelator(prov)
    lis = InteractshListener(prov, corr, _SERVER)
    calls: dict[str, list[Any]] = {"post": [], "get": []}
    responses: dict[str, Any] = {"post": None, "get": None}

    def _fake_post(url, **kwargs):
        calls["post"].append((url, kwargs))
        outcome = responses["post"]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome if outcome is not None else _FakeResponse({"message": "ok"})

    def _fake_get(url, **kwargs):
        calls["get"].append((url, kwargs))
        outcome = responses["get"]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome if outcome is not None else _FakeResponse({})

    monkeypatch.setattr(httpx, "post", _fake_post)
    monkeypatch.setattr(httpx, "get", _fake_get)
    return prov, corr, lis, calls, responses


class TestDecodeInteraction:
    def test_roundtrip(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        interaction = _http_interaction("a" * 33)
        aes_b64, data_b64 = _encrypt_interaction(private_key, interaction)
        decoded = decode_interaction(private_key, aes_b64, data_b64)
        assert decoded == interaction

    def test_short_ciphertext_raises(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        aes_b64, _ = _encrypt_interaction(private_key, _http_interaction("a" * 33))
        with pytest.raises(ValueError):
            decode_interaction(private_key, aes_b64, base64.b64encode(b"short").decode())


class TestKindMapping:
    @pytest.mark.parametrize(
        ("protocol", "qtype", "expected"),
        [
            ("http", "", InteractionKind.HTTP_REQUEST),
            ("https", "", InteractionKind.HTTPS_REQUEST),
            ("smtp", "", InteractionKind.SMTP_RCPT),
            ("dns", "A", InteractionKind.DNS_A),
            ("dns", "aaaa", InteractionKind.DNS_AAAA),
            ("dns", "TXT", InteractionKind.DNS_TXT),
            ("dns", "CNAME", InteractionKind.DNS_ANY),
            ("ftp", "", None),
        ],
    )
    def test_mapping(self, protocol, qtype, expected):
        assert _interaction_kind(protocol, qtype) is expected


class TestTimestampParsing:
    def test_rfc3339_with_nanoseconds(self):
        parsed = _parse_timestamp("2026-12-24T14:00:00.123456789Z")
        assert parsed is not None
        assert parsed.tzinfo is not None
        assert parsed.microsecond == 123456

    def test_garbage_is_none(self):
        assert _parse_timestamp("not-a-time") is None
        assert _parse_timestamp(None) is None
        assert _parse_timestamp("") is None


class TestRegister:
    def test_posts_expected_payload(self, stack):
        prov, _corr, lis, calls, _responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        lis.register(token)
        assert len(calls["post"]) == 1
        url, kwargs = calls["post"][0]
        assert url == f"{_SERVER}/register"
        payload = kwargs["json"]
        entry = prov.entry_for_token(token.id)
        assert payload["correlation-id"] == entry.cid
        assert payload["secret-key"] == entry.secret
        assert payload["public-key"] == prov.public_key_b64
        assert lis.registered_count() == 1

    def test_failure_is_soft(self, stack, monkeypatch):
        prov, _corr, lis, _calls, responses = stack
        responses["post"] = httpx.ConnectError("refused")
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        lis.register(token)  # must not raise
        assert lis.registered_count() == 0

    def test_unknown_token_skips_post(self, stack):
        _prov, _corr, lis, calls, _responses = stack
        foreign = InteractshOASTProvisioner(base_domain=_BASE)
        token = foreign.issue(tenant_id=TENANT, scan_id=SCAN)
        lis.register(token)
        assert calls["post"] == []


class TestPoll:
    def test_poll_once_decrypts_and_ingests(self, stack):
        prov, corr, lis, calls, responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        interaction = _http_interaction(token.path_token)
        aes_b64, data_b64 = _encrypt_interaction(prov.rsa_private_key, interaction)
        responses["get"] = _FakeResponse({"aes_key": aes_b64, "data": [data_b64]})
        stored = lis.poll_once(entry.cid)
        assert stored == 1
        url, kwargs = calls["get"][0]
        assert url == f"{_SERVER}/poll"
        assert kwargs["params"] == {"id": entry.cid, "secret": entry.secret}
        assert token.id in list(corr.known_tokens())
        interactions = list(corr.list_interactions(token.id))
        assert len(interactions) == 1
        assert interactions[0].kind is InteractionKind.HTTP_REQUEST

    def test_poll_dns_kind_mapping(self, stack):
        prov, corr, lis, _calls, responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        interaction = _http_interaction(token.path_token)
        interaction["protocol"] = "dns"
        interaction["q-type"] = "A"
        aes_b64, data_b64 = _encrypt_interaction(prov.rsa_private_key, interaction)
        responses["get"] = _FakeResponse({"aes_key": aes_b64, "data": [data_b64]})
        assert lis.poll_once(entry.cid) == 1
        interactions = list(corr.list_interactions(token.id))
        assert interactions[0].kind is InteractionKind.DNS_A

    def test_unmatched_unique_id_not_ingested(self, stack):
        prov, corr, lis, _calls, responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        foreign = "b" * 33  # valid shape, unknown cid
        interaction = _http_interaction(foreign)
        aes_b64, data_b64 = _encrypt_interaction(prov.rsa_private_key, interaction)
        responses["get"] = _FakeResponse({"aes_key": aes_b64, "data": [data_b64]})
        assert lis.poll_once(entry.cid) == 0
        assert token.id not in list(corr.known_tokens())

    def test_bad_item_is_skipped_not_fatal(self, stack):
        prov, _corr, lis, _calls, responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        interaction = _http_interaction(token.path_token)
        aes_b64, data_b64 = _encrypt_interaction(prov.rsa_private_key, interaction)
        responses["get"] = _FakeResponse(
            {"aes_key": aes_b64, "data": ["!!!not-base64!!!", data_b64]}
        )
        assert lis.poll_once(entry.cid) == 1

    def test_empty_response_stores_nothing(self, stack):
        prov, _corr, lis, _calls, responses = stack
        token = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        entry = prov.entry_for_token(token.id)
        responses["get"] = _FakeResponse({"aes_key": "", "data": []})
        assert lis.poll_once(entry.cid) == 0

    def test_poll_all_active_covers_every_token(self, stack, monkeypatch):
        prov, _corr, lis, _calls, _responses = stack
        t1 = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        t2 = prov.issue(tenant_id=TENANT, scan_id=SCAN)
        e1 = prov.entry_for_token(t1.id)
        e2 = prov.entry_for_token(t2.id)
        i1 = _http_interaction(t1.path_token)
        i2 = _http_interaction(t2.path_token)
        a1, d1 = _encrypt_interaction(prov.rsa_private_key, i1)
        _a2, d2 = _encrypt_interaction(prov.rsa_private_key, i2)
        # the real server returns ONLY the polled cid's interactions; mimic
        # that per-cid (a shared response would double-ingest under poll_all)
        per_cid = {e1.cid: [d1], e2.cid: [d2]}
        polled: list[str] = []

        def _per_cid_get(url, **kwargs):
            cid = str(kwargs["params"]["id"])
            polled.append(cid)
            return _FakeResponse({"aes_key": a1, "data": per_cid.get(cid, [])})

        monkeypatch.setattr(httpx, "get", _per_cid_get)
        total = lis.poll_all_active()
        assert total == 2
        assert set(polled) == {e1.cid, e2.cid}

    def test_poll_unknown_cid_returns_zero(self, stack):
        _prov, _corr, lis, calls, _responses = stack
        assert lis.poll_once("0" * 20) == 0
        assert calls["get"] == []
