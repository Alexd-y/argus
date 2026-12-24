"""Interactsh listener — token registration + interaction polling (E2d).

Implements :class:`~src.oast.listener_protocol.OASTListenerProtocol` against
a self-hosted interactsh server:

* :meth:`InteractshListener.register` POSTs the token's correlation id,
  secret and the provisioner's shared RSA public key to ``/register``;
* :meth:`InteractshListener.poll_once` / :meth:`poll_all_active` GET
  ``/poll?id=<cid>&secret=…`` and decrypt the response: the ``aes_key``
  field is RSA-OAEP(SHA-256) wrapped with the provisioner private key;
  each ``data`` item is base64(AES-CTR ciphertext) with the 16-byte IV
  prepended;
* decrypted interactions map onto :class:`~src.oast.correlator.OASTInteraction`
  (correlation on ``unique-id[:20]`` → provisioner token store) and flow
  into :meth:`OASTCorrelator.ingest`.

Registration is best-effort and synchronous with a short timeout: a failed
``/register`` degrades that token (callbacks never correlate) without
breaking :meth:`~src.oast.integration.OASTPlane.prepare`. Polling has no
scheduling of its own — the verifier/worker layer calls
:meth:`poll_all_active` (or ``poll_once``) on its own cadence;
:meth:`OASTCorrelator.wait_for_interaction` then unblocks.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
from datetime import UTC, datetime
from typing import Any, Final
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from src.oast.correlator import InteractionKind, OASTCorrelator, OASTInteraction
from src.oast.interactsh_provisioner import CORRELATION_ID_LENGTH
from src.oast.provisioner import OASTToken

_logger = logging.getLogger(__name__)

_AES_BLOCK_LEN: Final[int] = 16

_PROTOCOL_KINDS: Final[dict[str, InteractionKind]] = {
    "http": InteractionKind.HTTP_REQUEST,
    "https": InteractionKind.HTTPS_REQUEST,
    "smtp": InteractionKind.SMTP_RCPT,
}

_DNS_QTYPES: Final[dict[str, InteractionKind]] = {
    "A": InteractionKind.DNS_A,
    "AAAA": InteractionKind.DNS_AAAA,
    "TXT": InteractionKind.DNS_TXT,
}


def _interaction_kind(protocol: str, qtype: str) -> InteractionKind | None:
    """Map an interactsh interaction onto an :class:`InteractionKind`."""
    proto = (protocol or "").strip().lower()
    if proto == "dns":
        return _DNS_QTYPES.get((qtype or "").strip().upper(), InteractionKind.DNS_ANY)
    return _PROTOCOL_KINDS.get(proto)


def _rsa_oaep_sha256_decrypt(private_key: Any, ciphertext: bytes) -> bytes:
    """RSA-OAEP(SHA-256) unwrap of the per-message AES key."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _aes_ctr_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """AES-CTR decrypt (interactsh prepends the 16-byte IV to the blob)."""
    decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def decode_interaction(private_key: Any, aes_key_b64: str, data_b64: str) -> dict[str, Any]:
    """Decode one ``data`` item of a poll response into the interaction JSON.

    ``aes_key_b64`` is base64(RSA-OAEP-wrapped AES key); ``data_b64`` is
    base64(IV || AES-CTR ciphertext of the JSON interaction).
    """
    key = _rsa_oaep_sha256_decrypt(private_key, base64.b64decode(aes_key_b64))
    raw = base64.b64decode(data_b64)
    if len(raw) < _AES_BLOCK_LEN:
        raise ValueError("interaction ciphertext shorter than AES block")
    iv, body = raw[:_AES_BLOCK_LEN], raw[_AES_BLOCK_LEN:]
    return json.loads(_aes_ctr_decrypt(key, iv, body))


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse an interactsh RFC3339 timestamp; ``None`` when unparsable."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # Go emits up to nanosecond precision; keep microseconds only.
    if "." in text:
        head, _, tail = text.partition(".")
        frac = "".join(ch for ch in tail if ch.isdigit())[:6]
        if frac:
            text = f"{head}.{frac}".ljust(len(head) + 1 + 6, "0")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


class InteractshListener:
    """Registers interactsh tokens and ingests their polled interactions."""

    def __init__(
        self,
        provisioner: Any,
        correlator: OASTCorrelator,
        server_url: str,
        *,
        id_factory: Any = uuid4,
        timeout_s: float = 5.0,
    ) -> None:
        self._provisioner = provisioner
        self._correlator = correlator
        self._base = server_url.rstrip("/")
        self._id_factory = id_factory
        self._timeout = timeout_s
        self._lock = threading.Lock()
        self._registered: dict[UUID, OASTToken] = {}

    # -- protocol surface ------------------------------------------------

    def register(self, token: OASTToken) -> None:
        """POST ``/register`` for ``token``; best-effort (soft failure)."""
        entry = self._provisioner.entry_for_token(token.id)
        if entry is None:
            _logger.warning(
                "oast_interactsh_register_unknown_token",
                extra={"token_id": str(token.id)},
            )
            return
        payload = {
            "correlation-id": entry.cid,
            "secret-key": entry.secret,
            "public-key": self._provisioner.public_key_b64,
        }
        try:
            resp = httpx.post(f"{self._base}/register", json=payload, timeout=self._timeout)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001 — degrade, never break prepare()
            _logger.warning(
                "oast_interactsh_register_failed",
                extra={"token_id": str(token.id), "correlation_id": entry.cid, "error": str(exc)},
            )
            return
        with self._lock:
            self._registered[token.id] = token
        _logger.info(
            "oast_interactsh_registered",
            extra={"token_id": str(token.id), "correlation_id": entry.cid},
        )

    def unregister(self, token_id: UUID) -> None:
        with self._lock:
            self._registered.pop(token_id, None)
        entry = self._provisioner.entry_for_token(token_id)
        if entry is None:
            return
        try:
            httpx.post(
                f"{self._base}/deregister",
                params={"id": entry.cid, "secret": entry.secret},
                timeout=self._timeout,
            )
        except Exception:  # noqa: BLE001 — best-effort cleanup
            _logger.debug("oast_interactsh_deregister_failed", exc_info=True)

    def deliver(self, interaction: OASTInteraction) -> None:
        """Hand an interaction (fed externally) to the correlator."""
        self._correlator.ingest(interaction)

    # -- polling ---------------------------------------------------------

    def poll_once(self, cid: str) -> int:
        """Poll one correlation id; returns the number stored interactions."""
        entry = self._provisioner.entry_for_cid(cid)
        if entry is None:
            _logger.warning(
                "oast_interactsh_poll_unknown_cid",
                extra={"correlation_id": cid},
            )
            return 0
        resp = httpx.get(
            f"{self._base}/poll",
            params={"id": cid, "secret": entry.secret},
            timeout=self._timeout,
        )
        resp.raise_for_status()
        body = resp.json()
        aes_key = str(body.get("aes_key") or "")
        data = body.get("data") or []
        stored = 0
        if not aes_key:
            return 0
        for item in data:
            try:
                interaction = decode_interaction(
                    self._provisioner.rsa_private_key, aes_key, str(item)
                )
            except Exception:  # noqa: BLE001 — one bad item must not kill the poll
                _logger.warning("oast_interactsh_decrypt_failed", exc_info=True)
                continue
            stored += self._ingest_interaction(interaction)
        return stored

    def poll_all_active(self) -> int:
        """Poll every active correlation id; returns total stored count."""
        total = 0
        for cid in self._provisioner.active_cids():
            try:
                total += self.poll_once(cid)
            except Exception:  # noqa: BLE001 — keep polling the rest
                _logger.warning(
                    "oast_interactsh_poll_failed",
                    extra={"correlation_id": cid},
                    exc_info=True,
                )
        return total

    def registered_count(self) -> int:
        with self._lock:
            return len(self._registered)

    # -- internals -------------------------------------------------------

    def _ingest_interaction(self, interaction: dict[str, Any]) -> int:
        unique_id = str(interaction.get("unique-id") or "")
        cid = unique_id[:CORRELATION_ID_LENGTH]
        token = self._provisioner.token_for_cid(cid)
        if token is None:
            _logger.debug(
                "oast_interactsh_unmatched_interaction",
                extra={"unique_id": unique_id},
            )
            return 0
        kind = _interaction_kind(
            str(interaction.get("protocol") or ""),
            str(interaction.get("q-type") or ""),
        )
        if kind is None:
            _logger.warning(
                "oast_interactsh_unknown_protocol",
                extra={"protocol": interaction.get("protocol")},
            )
            return 0
        raw_request = str(interaction.get("raw-request") or "")
        metadata = {
            "protocol": str(interaction.get("protocol") or "")[:32],
            "unique_id": unique_id[:64],
            "full_id": str(interaction.get("full-id") or "")[:128],
        }
        qtype = str(interaction.get("q-type") or "").strip()
        if qtype:
            metadata["q_type"] = qtype[:16]
        try:
            ob = OASTInteraction.build(
                id=self._id_factory(),
                token_id=token.id,
                kind=kind,
                source_ip=str(interaction.get("remote-address") or "0.0.0.0"),
                raw_request_bytes=raw_request.encode("utf-8"),
                metadata=metadata,
                received_at=_parse_timestamp(interaction.get("timestamp")),
            )
        except Exception:  # noqa: BLE001 — malformed interaction payload
            _logger.warning(
                "oast_interactsh_interaction_build_failed",
                extra={"unique_id": unique_id},
                exc_info=True,
            )
            return 0
        self._correlator.ingest(ob)
        _logger.info(
            "oast_interactsh_interaction_ingested",
            extra={
                "token_id": str(token.id),
                "correlation_id": cid,
                "kind": kind.value,
            },
        )
        return 1


__all__ = [
    "InteractshListener",
    "decode_interaction",
]
