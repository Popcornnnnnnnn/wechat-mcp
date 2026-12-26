# Copyright (C) 2026 chatvault-mcp contributors
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Wire formats, merge policy and validation for the end-to-end sync spike."""
from __future__ import annotations

import json
import time
from typing import Any, Iterable, Mapping

from chatvault_mcp.sync_e2e.crypto import (
    AuthenticationError,
    DecryptionError,
    DeviceIdentity,
    KEY_LEN,
    PublicIdentity,
    b64d,
    b64e,
    canonical_json,
    derive_grant_tag,
    aead_decrypt,
    aead_encrypt,
    validate_vault_id,
    verify_signature,
)


ENVELOPE_SCHEMA = "chatvault.e2e.envelope.v1"
GRANT_SCHEMA = "chatvault.e2e.grant.v1"
GRANT_PAYLOAD_SCHEMA = "chatvault.e2e.grant_payload.v1"
CHANGESET_SCHEMA = "chatvault.e2e.changeset.v1"
JOIN_TICKET_SCHEMA = "chatvault.e2e.join.ticket.v1"
STATE_SCHEMA = "chatvault.e2e.state.v1"

DOMAIN_WATERMARK = "watermark"
DOMAIN_KV = "kv"
DOMAIN_RECEIPT = "receipt"
DOMAIN_CONTROL = "control"
OP_DOMAINS = frozenset({DOMAIN_WATERMARK, DOMAIN_KV, DOMAIN_RECEIPT, DOMAIN_CONTROL})

RECEIPT_STATE_RANK = {
    "staged": 1,
    "unwired": 2,
    "pending": 3,
    "awaiting_approval": 4,
    "sending": 5,
    "submitted": 6,
    "unknown": 7,
    "failed": 8,
    "rejected": 9,
    "sent": 10,
}


def envelope_aad(vault_id: str, epoch: int) -> bytes:
    vault = validate_vault_id(vault_id)
    if type(epoch) is not int or epoch < 0:
        raise ValueError("Epoch must be a non-negative integer")
    return f"{ENVELOPE_SCHEMA}|{vault}|{epoch}".encode("ascii")


def encrypt_changeset(vault_id: str, epoch: int, epoch_key: bytes, changeset: Mapping[str, Any]) -> dict[str, Any]:
    """Encrypt one signed changeset into the opaque relay envelope."""
    if not isinstance(changeset, Mapping):
        raise ValueError("Changeset must be an object")
    aad = envelope_aad(vault_id, epoch)
    nonce, ciphertext = aead_encrypt(epoch_key, canonical_json(changeset), aad=aad)
    return {
        "schema": ENVELOPE_SCHEMA,
        "vault_id": validate_vault_id(vault_id),
        "key_epoch": epoch,
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def envelope_metadata(envelope: Any) -> tuple[str, int]:
    if not isinstance(envelope, Mapping):
        raise DecryptionError("Envelope must be an object")
    if envelope.get("schema") != ENVELOPE_SCHEMA:
        raise DecryptionError("Unsupported envelope schema")
    vault_id = envelope.get("vault_id")
    epoch = envelope.get("key_epoch")
    if not isinstance(vault_id, str) or not vault_id:
        raise DecryptionError("Invalid envelope vault id")
    if type(epoch) is not int or epoch < 0:
        raise DecryptionError("Invalid envelope key epoch")
    return vault_id, epoch


def decrypt_changeset(envelope: Any, epoch_key: bytes) -> dict[str, Any]:
    """Open an envelope with the epoch content key and return the changeset object."""
    vault_id, epoch = envelope_metadata(envelope)
    try:
        nonce = b64d(envelope.get("nonce"))
        ciphertext = b64d(envelope.get("ciphertext"))
    except ValueError as exc:
        raise DecryptionError("Malformed envelope fields") from exc
    if len(nonce) != 12:
        raise DecryptionError("Invalid envelope nonce")
    plaintext = aead_decrypt(epoch_key, nonce, ciphertext, aad=envelope_aad(vault_id, epoch))
    try:
        decoded = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("Envelope payload is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise DecryptionError("Envelope payload must be an object")
    return decoded


def validate_changeset(changeset: Any, expected_vault_id: str) -> None:
    if not isinstance(changeset, Mapping):
        raise ValueError("Changeset must be an object")
    if changeset.get("schema") != CHANGESET_SCHEMA or changeset.get("v") != 1:
        raise ValueError("Unsupported changeset schema")
    if changeset.get("vault_id") != expected_vault_id:
        raise ValueError("Changeset vault id mismatch")
    for field in ("changeset_id", "device_id"):
        value = changeset.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"Invalid changeset {field}")
    for field in ("counter", "lamport"):
        value = changeset.get(field)
        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid changeset {field}")
    if type(changeset.get("created_at")) is not int:
        raise ValueError("Invalid changeset created_at")
    ops = changeset.get("ops")
    if not isinstance(ops, list) or not ops:
        raise ValueError("Changeset must contain operations")
    for op in ops:
        if not isinstance(op, Mapping):
            raise ValueError("Operation must be an object")
        if not isinstance(op.get("op_id"), str) or not op.get("op_id"):
            raise ValueError("Operation missing op_id")
        if op.get("domain") not in OP_DOMAINS:
            raise ValueError("Unsupported operation domain")
        key = op.get("key")
        if not isinstance(key, str) or not key:
            raise ValueError("Operation key must be a non-empty string")
        if "value" not in op:
            raise ValueError("Operation missing value")
    signature = changeset.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("Changeset missing signature")


def changeset_signing_payload(changeset: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in changeset.items() if key != "signature"}


def signing_bytes(changeset: Mapping[str, Any]) -> bytes:
    return canonical_json(changeset_signing_payload(changeset))


def normalize_watermark_value(value: Any) -> tuple[int, ...]:
    """Watermarks are non-negative integers or composite non-negative int tuples."""
    if type(value) is int and value >= 0:
        return (value,)
    if isinstance(value, list) and value and all(type(item) is int and item >= 0 for item in value):
        return tuple(value)
    raise ValueError("Watermark must be a non-negative integer or non-empty integer list")


def receipt_state_rank(state: Any) -> int:
    if not isinstance(state, str) or not state:
        raise ValueError("Receipt value requires a non-empty state string")
    return RECEIPT_STATE_RANK.get(state, 0)


def grant_aad(vault_id: str, recipient_tag: str) -> bytes:
    vault = validate_vault_id(vault_id)
    if not isinstance(recipient_tag, str) or not recipient_tag.isascii() or not recipient_tag:
        raise ValueError("Invalid grant recipient tag")
    return f"{GRANT_SCHEMA}|{vault}|{recipient_tag}".encode("ascii")


def _normalize_devices(devices: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(devices, Mapping):
        raise ValueError("Devices must be an object")
    normalized: dict[str, dict[str, Any]] = {}
    for device_id, raw in devices.items():
        identity = PublicIdentity.from_dict(raw)
        if identity.device_id != device_id:
            raise ValueError("Device registry key does not match identity")
        normalized[device_id] = identity.to_dict()
    return dict(sorted(normalized.items()))


def build_grant(
    vault_id: str,
    recipient: PublicIdentity,
    *,
    epoch_keys: Mapping[int, bytes],
    devices: Mapping[str, Any],
    revoked: Iterable[str],
    epoch: int,
    grantor: DeviceIdentity,
) -> dict[str, Any]:
    """Build an opaque, signed, sealed key grant for one recipient device."""
    vault = validate_vault_id(vault_id)
    if type(epoch) is not int or epoch < 0:
        raise ValueError("Epoch must be a non-negative integer")
    normalized_devices = _normalize_devices(devices)
    if grantor.device_id not in normalized_devices:
        raise ValueError("Grantor must be present in the device registry")
    revoked_ids = sorted({str(item) for item in revoked})
    if recipient.device_id not in normalized_devices:
        raise ValueError("Recipient must be present in the device registry")
    for key_epoch, key in epoch_keys.items():
        if type(key_epoch) is not int or key_epoch < 0:
            raise ValueError("Epoch key identifier must be non-negative")
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
            raise ValueError("Epoch key must be 32 bytes")
    body = {
        "schema": GRANT_PAYLOAD_SCHEMA,
        "vault_id": vault,
        "recipient_device_id": recipient.device_id,
        "epoch": epoch,
        "epoch_keys": {str(key_epoch): b64e(key) for key_epoch, key in sorted(epoch_keys.items())},
        "devices": normalized_devices,
        "revoked": revoked_ids,
        "issued_by": grantor.device_id,
        "issued_at": int(time.time()),
    }
    signature = b64e(grantor.sign(canonical_json(body)))
    payload = {**body, "signature": signature}
    recipient_tag = derive_grant_tag(vault, recipient.encryption_key)
    sealed = grantor.seal_to(
        recipient,
        canonical_json(payload),
        aad=grant_aad(vault, recipient_tag),
    )
    return {
        "schema": GRANT_SCHEMA,
        "vault_id": vault,
        "recipient_tag": recipient_tag,
        "sealed": sealed,
    }


def open_grant_sealed(grant: Any, recipient: DeviceIdentity) -> dict[str, Any]:
    """Open the sealed grant envelope addressed to *recipient* without checking the issuer."""
    if not isinstance(grant, Mapping):
        raise DecryptionError("Grant must be an object")
    if grant.get("schema") != GRANT_SCHEMA:
        raise DecryptionError("Unsupported grant schema")
    vault_id = grant.get("vault_id")
    recipient_tag = grant.get("recipient_tag")
    if not isinstance(vault_id, str) or not vault_id:
        raise DecryptionError("Invalid grant vault id")
    if not isinstance(recipient_tag, str) or not recipient_tag:
        raise DecryptionError("Invalid grant recipient tag")
    expected_tag = derive_grant_tag(vault_id, recipient.public_identity.encryption_key)
    if recipient_tag != expected_tag:
        raise AuthenticationError("Grant is not addressed to this device")
    plaintext = recipient.open_sealed(grant.get("sealed"), aad=grant_aad(vault_id, recipient_tag))
    try:
        decoded = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("Grant payload is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise DecryptionError("Grant payload must be an object")
    if decoded.get("schema") != GRANT_PAYLOAD_SCHEMA:
        raise DecryptionError("Unsupported grant payload schema")
    if decoded.get("vault_id") != vault_id:
        raise AuthenticationError("Grant vault mismatch")
    if decoded.get("recipient_device_id") != recipient.device_id:
        raise AuthenticationError("Grant recipient mismatch")
    if type(decoded.get("epoch")) is not int or decoded["epoch"] < 0:
        raise DecryptionError("Invalid grant epoch")
    return decoded


def verify_grant_payload(raw_payload: Mapping[str, Any], grantor_public: PublicIdentity) -> dict[str, Any]:
    """Verify a decrypted grant payload signature and normalize its fields."""
    if not isinstance(raw_payload, Mapping):
        raise DecryptionError("Grant payload must be an object")
    issued_by = raw_payload.get("issued_by")
    if issued_by != grantor_public.device_id:
        raise AuthenticationError("Grant issuer mismatch")
    try:
        if raw_payload.get("schema") != GRANT_PAYLOAD_SCHEMA:
            raise ValueError("Unsupported grant payload schema")
        vault_id = validate_vault_id(raw_payload.get("vault_id"))
        recipient_device_id = raw_payload.get("recipient_device_id")
        if not isinstance(recipient_device_id, str) or not recipient_device_id:
            raise ValueError("Invalid grant recipient device id")
        signature = b64d(raw_payload.get("signature"))
        devices = _normalize_devices(raw_payload.get("devices"))
        revoked_raw = raw_payload.get("revoked")
        if not isinstance(revoked_raw, list) or not all(isinstance(item, str) for item in revoked_raw):
            raise ValueError("Invalid revoked device list")
        epoch_keys_raw = raw_payload.get("epoch_keys")
        if not isinstance(epoch_keys_raw, Mapping) or not epoch_keys_raw:
            raise ValueError("Grant missing epoch keys")
        epoch_keys: dict[int, bytes] = {}
        for epoch_text, key_text in epoch_keys_raw.items():
            if not isinstance(epoch_text, str) or not epoch_text.isdigit():
                raise ValueError("Invalid epoch key identifier")
            key = b64d(key_text)
            if len(key) != KEY_LEN:
                raise ValueError("Invalid epoch key length")
            epoch_keys[int(epoch_text)] = key
        epoch = raw_payload.get("epoch")
        if type(epoch) is not int or epoch < 0:
            raise ValueError("Invalid grant epoch")
        issued_at = raw_payload.get("issued_at")
        if type(issued_at) is not int:
            raise ValueError("Invalid grant issued_at")
    except ValueError as exc:
        raise DecryptionError("Malformed grant payload") from exc
    if grantor_public.device_id not in devices:
        raise AuthenticationError("Grant issuer is not registered in the payload")
    revoked_sorted = sorted(set(revoked_raw))
    signed_body = {
        "schema": GRANT_PAYLOAD_SCHEMA,
        "vault_id": vault_id,
        "recipient_device_id": recipient_device_id,
        "epoch": epoch,
        "epoch_keys": {str(key_epoch): b64e(key) for key_epoch, key in sorted(epoch_keys.items())},
        "devices": devices,
        "revoked": revoked_sorted,
        "issued_by": issued_by,
        "issued_at": issued_at,
    }
    verify_signature(grantor_public, canonical_json(signed_body), signature)
    signed_body["epoch_keys"] = epoch_keys
    return signed_body


def open_grant(grant: Any, recipient: DeviceIdentity, grantor_public: PublicIdentity) -> dict[str, Any]:
    """Open and authenticate a grant from one known issuer device."""
    raw = open_grant_sealed(grant, recipient)
    return verify_grant_payload(raw, grantor_public)


def make_join_ticket(vault_id: str, inviter: PublicIdentity) -> dict[str, Any]:
    return {
        "schema": JOIN_TICKET_SCHEMA,
        "vault_id": validate_vault_id(vault_id),
        "inviter": inviter.to_dict(),
        "issued_at": int(time.time()),
    }


def parse_join_ticket(ticket: Any) -> tuple[str, PublicIdentity]:
    if not isinstance(ticket, Mapping):
        raise ValueError("Join ticket must be an object")
    if ticket.get("schema") != JOIN_TICKET_SCHEMA:
        raise ValueError("Unsupported join ticket schema")
    vault_id = validate_vault_id(ticket.get("vault_id"))
    inviter = PublicIdentity.from_dict(ticket.get("inviter"))
    return vault_id, inviter


__all__ = [
    "CHANGESET_SCHEMA",
    "DOMAIN_CONTROL",
    "DOMAIN_KV",
    "DOMAIN_RECEIPT",
    "DOMAIN_WATERMARK",
    "ENVELOPE_SCHEMA",
    "GRANT_PAYLOAD_SCHEMA",
    "GRANT_SCHEMA",
    "JOIN_TICKET_SCHEMA",
    "OP_DOMAINS",
    "RECEIPT_STATE_RANK",
    "STATE_SCHEMA",
    "build_grant",
    "changeset_signing_payload",
    "decrypt_changeset",
    "encrypt_changeset",
    "envelope_aad",
    "envelope_metadata",
    "grant_aad",
    "make_join_ticket",
    "normalize_watermark_value",
    "open_grant",
    "open_grant_sealed",
    "parse_join_ticket",
    "receipt_state_rank",
    "signing_bytes",
    "validate_changeset",
    "verify_grant_payload",
]
