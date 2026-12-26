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

"""Client-side cryptography for the issue #64 end-to-end sync spike.

Key hierarchy
-------------
passphrase --PBKDF2-HMAC-SHA256--> KEK --AES-256-GCM--> master key
recovery key = printable encoding of the master key
master key --AES-256-GCM--> local secret bundle
    device Ed25519 signing key, device X25519 encryption key
    random per-epoch content keys (AES-256-GCM changeset encryption)

Relay-facing bytes are opaque AES-256-GCM envelopes, seals and tags.  Epoch
content keys are independent random keys distributed per device so a revoked
device cannot derive a new epoch key from the master key it already holds.
The surrounding prototype and its persistence are not audited production code.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Mapping, Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from chatvault_mcp.private_files import open_private_input, private_output


class SyncError(Exception):
    """Base error for the end-to-end sync prototype."""


class SyncCryptoError(SyncError):
    """Base class for cryptographic validation failures."""


class AuthenticationError(SyncCryptoError):
    """A secret, grant, signature or keystore authentication check failed."""


class SignatureError(AuthenticationError):
    """A device signature was invalid."""


class DecryptionError(SyncCryptoError):
    """An authenticated ciphertext could not be opened."""


class KeystoreError(SyncCryptoError):
    """A local keystore is malformed or unsupported."""


class StateError(SyncError):
    """A local persisted sync state is malformed or inconsistent."""


SCHEMA_VERSION = 1
KEYSTORE_SCHEMA = "chatvault.e2e.keystore.v1"
IDENTITY_SCHEMA = "chatvault.e2e.device.v1"
DEFAULT_PBKDF2_ITERATIONS = 600_000
KEY_LEN = 32
NONCE_LEN = 12
SALT_LEN = 16
DEVICE_ID_PREFIX = "dev_"
RECOVERY_KEY_PREFIX = "CV-RECOVERY-1-"

_MASTER_AAD = b"chatvault.e2e.keystore.master.v1"
_PAYLOAD_AAD = b"chatvault.e2e.keystore.payload.v1"
_SEAL_SALT = b"chatvault.e2e.seal.v1"


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Expected base64 text")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid base64 value") from exc


def canonical_json(value: Any) -> bytes:
    """Deterministic UTF-8 JSON used for signatures, AAD and payloads."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def new_key() -> bytes:
    return os.urandom(KEY_LEN)


def new_nonce() -> bytes:
    return os.urandom(NONCE_LEN)


def _validate_key(key: bytes, *, label: str = "key") -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
        raise ValueError(f"{label} must be {KEY_LEN} raw bytes")
    return bytes(key)


def derive_kek(passphrase: str | bytes, salt: bytes, *, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> bytes:
    """Derive a 32-byte key-encryption key from a passphrase using PBKDF2-HMAC-SHA256."""
    if isinstance(passphrase, str):
        pass_bytes = passphrase.encode("utf-8")
    elif isinstance(passphrase, (bytes, bytearray)):
        pass_bytes = bytes(passphrase)
    else:
        raise ValueError("Passphrase must be text or bytes")
    if not pass_bytes:
        raise ValueError("Passphrase must not be empty")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < SALT_LEN:
        raise ValueError(f"Salt must be at least {SALT_LEN} bytes")
    if type(iterations) is not int or iterations < 1:
        raise ValueError("PBKDF2 iterations must be a positive integer")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=bytes(salt),
        iterations=iterations,
    )
    return kdf.derive(pass_bytes)


def derive_subkey(ikm: bytes, *, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """Derive key material from shared input with HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    )
    return hkdf.derive(bytes(ikm))


def aead_encrypt(key: bytes, plaintext: bytes, *, aad: bytes) -> tuple[bytes, bytes]:
    key_bytes = _validate_key(key)
    nonce = new_nonce()
    ciphertext = AESGCM(key_bytes).encrypt(nonce, bytes(plaintext), bytes(aad))
    return nonce, ciphertext


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, *, aad: bytes) -> bytes:
    key_bytes = _validate_key(key)
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_LEN:
        raise DecryptionError("Invalid AEAD nonce length")
    if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
        raise DecryptionError("Missing AEAD ciphertext")
    try:
        return AESGCM(key_bytes).decrypt(bytes(nonce), bytes(ciphertext), bytes(aad))
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("AEAD authentication failed") from exc


def encode_recovery_key(master_key: bytes) -> str:
    key = _validate_key(master_key, label="master key")
    body = base64.b32encode(key).decode("ascii").rstrip("=")
    return f"{RECOVERY_KEY_PREFIX}{body}"


def decode_recovery_key(text: str) -> bytes:
    if not isinstance(text, str):
        raise AuthenticationError("Invalid recovery key")
    cleaned = text.strip().upper()
    if not cleaned.startswith(RECOVERY_KEY_PREFIX):
        raise AuthenticationError("Invalid recovery key prefix")
    body = cleaned[len(RECOVERY_KEY_PREFIX) :]
    if len(body) != 52:
        raise AuthenticationError("Invalid recovery key length")
    try:
        raw = base64.b32decode(body + "====", casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise AuthenticationError("Invalid recovery key encoding") from exc
    if len(raw) != KEY_LEN:
        raise AuthenticationError("Invalid recovery key length")
    return raw


def make_device_id(signing_key: bytes, encryption_key: bytes) -> str:
    digest = hashlib.blake2s(
        b"chatvault-e2e/device/v1\x00" + bytes(signing_key) + bytes(encryption_key),
        digest_size=16,
    ).hexdigest()
    return f"{DEVICE_ID_PREFIX}{digest}"


def derive_grant_tag(vault_id: str, encryption_key: bytes) -> str:
    """Opaque relay routing tag: does not expose the recipient device id."""
    if not isinstance(vault_id, str) or not vault_id.isascii() or not vault_id:
        raise ValueError("Invalid vault id")
    digest = hashlib.blake2s(
        b"chatvault-e2e/grant-tag/v1\x00" + vault_id.encode("ascii") + bytes(encryption_key),
        digest_size=16,
    ).hexdigest()
    return f"tag_{digest}"


def validate_vault_id(vault_id: Any) -> str:
    if not isinstance(vault_id, str) or not vault_id or not vault_id.isascii() or "|" in vault_id:
        raise ValueError("Invalid vault id")
    return vault_id


class PublicIdentity:
    """Public device identity used to verify signatures and seal grants."""

    __slots__ = ("device_id", "signing_key", "encryption_key")

    def __init__(self, device_id: str, signing_key: bytes, encryption_key: bytes):
        if not isinstance(device_id, str) or not device_id.startswith(DEVICE_ID_PREFIX):
            raise ValueError("Invalid device id")
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) != KEY_LEN:
            raise ValueError("Invalid Ed25519 public key")
        if not isinstance(encryption_key, (bytes, bytearray)) or len(encryption_key) != KEY_LEN:
            raise ValueError("Invalid X25519 public key")
        expected = make_device_id(bytes(signing_key), bytes(encryption_key))
        if device_id != expected:
            raise ValueError("Device id does not match public keys")
        self.device_id = device_id
        self.signing_key = bytes(signing_key)
        self.encryption_key = bytes(encryption_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": IDENTITY_SCHEMA,
            "device_id": self.device_id,
            "signing_key": b64e(self.signing_key),
            "encryption_key": b64e(self.encryption_key),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "PublicIdentity":
        if not isinstance(data, Mapping):
            raise ValueError("Device identity must be an object")
        if data.get("schema") != IDENTITY_SCHEMA:
            raise ValueError("Unsupported device identity schema")
        device_id = data.get("device_id")
        signing = b64d(data.get("signing_key"))
        encryption = b64d(data.get("encryption_key"))
        return cls(device_id, signing, encryption)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PublicIdentity):
            return NotImplemented
        return (
            self.device_id == other.device_id
            and self.signing_key == other.signing_key
            and self.encryption_key == other.encryption_key
        )

    def __repr__(self) -> str:
        return f"PublicIdentity(device_id={self.device_id!r})"


def verify_signature(public: PublicIdentity, data: bytes, signature: bytes) -> None:
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise SignatureError("Invalid Ed25519 signature length")
    try:
        key = Ed25519PublicKey.from_public_bytes(public.signing_key)
        key.verify(bytes(signature), bytes(data))
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError("Device signature verification failed") from exc


def seal_to(recipient_encryption_key: bytes, plaintext: bytes, *, aad: bytes) -> dict[str, str]:
    """Seal plaintext to a recipient X25519 public key with ephemeral ECDH + AES-GCM."""
    if not isinstance(recipient_encryption_key, (bytes, bytearray)) or len(recipient_encryption_key) != KEY_LEN:
        raise ValueError("Invalid recipient encryption key")
    recipient = X25519PublicKey.from_public_bytes(bytes(recipient_encryption_key))
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(recipient)
    wrap_key = derive_subkey(shared, salt=_SEAL_SALT, info=bytes(aad), length=KEY_LEN)
    nonce, ciphertext = aead_encrypt(wrap_key, bytes(plaintext), aad=bytes(aad))
    ephemeral_pub = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return {
        "ephemeral_key": b64e(ephemeral_pub),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


class DeviceIdentity:
    """Long-lived per-device signing and key-exchange identity."""

    def __init__(self, signing_private: Ed25519PrivateKey, encryption_private: X25519PrivateKey):
        self._signing_private = signing_private
        self._encryption_private = encryption_private
        signing_pub = signing_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        encryption_pub = encryption_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self._public = PublicIdentity(make_device_id(signing_pub, encryption_pub), signing_pub, encryption_pub)

    @classmethod
    def generate(cls) -> "DeviceIdentity":
        return cls(Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @property
    def device_id(self) -> str:
        return self._public.device_id

    @property
    def public_identity(self) -> PublicIdentity:
        return self._public

    @property
    def public_dict(self) -> dict[str, Any]:
        return self._public.to_dict()

    def sign(self, data: bytes) -> bytes:
        return self._signing_private.sign(bytes(data))

    def verify(self, data: bytes, signature: bytes) -> None:
        verify_signature(self._public, data, signature)

    def open_sealed(self, sealed: Any, *, aad: bytes) -> bytes:
        if not isinstance(sealed, Mapping):
            raise DecryptionError("Malformed sealed box")
        try:
            ephemeral_pub = X25519PublicKey.from_public_bytes(b64d(sealed.get("ephemeral_key")))
            nonce = b64d(sealed.get("nonce"))
            ciphertext = b64d(sealed.get("ciphertext"))
        except ValueError as exc:
            raise DecryptionError("Malformed sealed box fields") from exc
        try:
            shared = self._encryption_private.exchange(ephemeral_pub)
        except ValueError as exc:
            raise DecryptionError("Invalid sealed ephemeral key") from exc
        wrap_key = derive_subkey(shared, salt=_SEAL_SALT, info=bytes(aad), length=KEY_LEN)
        return aead_decrypt(wrap_key, nonce, ciphertext, aad=aad)

    def seal_to(self, recipient: PublicIdentity, plaintext: bytes, *, aad: bytes) -> dict[str, str]:
        return seal_to(recipient.encryption_key, plaintext, aad=aad)

    def to_private_dict(self) -> dict[str, Any]:
        return {
            "schema": IDENTITY_SCHEMA,
            "device_id": self.device_id,
            "signing_private_key": b64e(
                self._signing_private.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ),
            "encryption_private_key": b64e(
                self._encryption_private.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ),
        }

    @classmethod
    def from_private_dict(cls, data: Any) -> "DeviceIdentity":
        if not isinstance(data, Mapping):
            raise KeystoreError("Device identity must be an object")
        if data.get("schema") != IDENTITY_SCHEMA:
            raise KeystoreError("Unsupported device identity schema")
        try:
            signing_raw = b64d(data.get("signing_private_key"))
            encryption_raw = b64d(data.get("encryption_private_key"))
            if len(signing_raw) != KEY_LEN or len(encryption_raw) != KEY_LEN:
                raise ValueError("Invalid private key length")
            identity = cls(
                Ed25519PrivateKey.from_private_bytes(signing_raw),
                X25519PrivateKey.from_private_bytes(encryption_raw),
            )
        except (ValueError, TypeError) as exc:
            raise KeystoreError("Invalid device private key material") from exc
        if data.get("device_id") != identity.device_id:
            raise KeystoreError("Device id does not match private key material")
        return identity


class KeyStore:
    """Locally persisted device secret bundle, protected by a passphrase KEK."""

    def __init__(
        self,
        vault_id: str,
        identity: DeviceIdentity,
        master_key: bytes,
        epoch_keys: Mapping[int, bytes],
        *,
        kdf_salt: bytes,
        kdf_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        created_at: Optional[int] = None,
        wrapped_master: Optional[Mapping[str, Any]] = None,
        payload_box: Optional[Mapping[str, Any]] = None,
    ):
        self.vault_id = validate_vault_id(vault_id)
        if not isinstance(identity, DeviceIdentity):
            raise KeystoreError("Identity must be a DeviceIdentity")
        self._identity = identity
        self._master_key = _validate_key(bytes(master_key), label="master key")
        self._epoch_keys: dict[int, bytes] = {}
        for epoch, key in dict(epoch_keys).items():
            self.add_epoch_key(epoch, key)
        if not isinstance(kdf_salt, (bytes, bytearray)) or len(kdf_salt) < SALT_LEN:
            raise KeystoreError("Invalid KDF salt")
        if type(kdf_iterations) is not int or kdf_iterations < 1:
            raise KeystoreError("Invalid KDF iterations")
        self._kdf_salt = bytes(kdf_salt)
        self._kdf_iterations = kdf_iterations
        self._created_at = int(time.time()) if created_at is None else int(created_at)
        self._wrapped_master: dict[str, Any] = dict(wrapped_master) if wrapped_master is not None else {}
        self._payload_box: dict[str, Any] = dict(payload_box) if payload_box is not None else {}

    @classmethod
    def create(cls, passphrase: str, *, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> "KeyStore":
        identity = DeviceIdentity.generate()
        store = cls(
            vault_id=os.urandom(16).hex(),
            identity=identity,
            master_key=new_key(),
            epoch_keys={0: new_key()},
            kdf_salt=os.urandom(SALT_LEN),
            kdf_iterations=iterations,
        )
        store._seal_master(passphrase)
        store._seal_payload()
        return store

    @classmethod
    def create_for_identity(
        cls,
        vault_id: str,
        identity: DeviceIdentity,
        epoch_keys: Mapping[int, bytes],
        passphrase: str,
        *,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> "KeyStore":
        store = cls(
            vault_id=vault_id,
            identity=identity,
            master_key=new_key(),
            epoch_keys=dict(epoch_keys),
            kdf_salt=os.urandom(SALT_LEN),
            kdf_iterations=iterations,
        )
        store._seal_master(passphrase)
        store._seal_payload()
        return store

    @property
    def identity(self) -> DeviceIdentity:
        return self._identity

    @property
    def master_key(self) -> bytes:
        return self._master_key

    @property
    def epoch_keys(self) -> dict[int, bytes]:
        return dict(self._epoch_keys)

    @property
    def kdf_iterations(self) -> int:
        return self._kdf_iterations

    def epoch_key(self, epoch: int) -> Optional[bytes]:
        return self._epoch_keys.get(epoch)

    def add_epoch_key(self, epoch: int, key: bytes) -> None:
        if type(epoch) is not int or epoch < 0:
            raise ValueError("Epoch must be a non-negative integer")
        key_bytes = _validate_key(key, label="epoch key")
        existing = self._epoch_keys.get(epoch)
        if existing is not None:
            if existing != key_bytes:
                raise ValueError(f"Epoch {epoch} already has a different key")
            return
        self._epoch_keys[epoch] = key_bytes

    def recovery_key(self) -> str:
        return encode_recovery_key(self._master_key)

    def _seal_master(self, passphrase: str) -> None:
        kek = derive_kek(passphrase, self._kdf_salt, iterations=self._kdf_iterations)
        nonce, ciphertext = aead_encrypt(kek, self._master_key, aad=_MASTER_AAD)
        self._wrapped_master = {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}

    def _seal_payload(self) -> None:
        payload = {
            "vault_id": self.vault_id,
            "device": self._identity.to_private_dict(),
            "epoch_keys": {str(epoch): b64e(key) for epoch, key in sorted(self._epoch_keys.items())},
            "created_at": self._created_at,
        }
        nonce, ciphertext = aead_encrypt(self._master_key, canonical_json(payload), aad=_PAYLOAD_AAD)
        self._payload_box = {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}

    def to_dict(self) -> dict[str, Any]:
        if not self._wrapped_master or not self._payload_box:
            raise KeystoreError("Keystore has not been sealed")
        return {
            "schema": KEYSTORE_SCHEMA,
            "kdf": {
                "name": "pbkdf2-hmac-sha256",
                "salt": b64e(self._kdf_salt),
                "iterations": self._kdf_iterations,
            },
            "wrapped_master": dict(self._wrapped_master),
            "payload": dict(self._payload_box),
        }

    @classmethod
    def unlock(
        cls,
        data: Any,
        *,
        passphrase: Optional[str] = None,
        recovery_key: Optional[str] = None,
    ) -> "KeyStore":
        if not isinstance(data, Mapping):
            raise KeystoreError("Keystore must be an object")
        if data.get("schema") != KEYSTORE_SCHEMA:
            raise KeystoreError("Unsupported keystore schema")
        kdf = data.get("kdf")
        if not isinstance(kdf, Mapping) or kdf.get("name") != "pbkdf2-hmac-sha256":
            raise KeystoreError("Unsupported keystore KDF")
        try:
            salt = b64d(kdf.get("salt"))
        except ValueError as exc:
            raise KeystoreError("Invalid keystore salt") from exc
        iterations = kdf.get("iterations")
        if type(iterations) is not int or iterations < 1:
            raise KeystoreError("Invalid keystore iterations")
        wrapped = data.get("wrapped_master")
        payload_box = data.get("payload")
        if not isinstance(wrapped, Mapping) or not isinstance(payload_box, Mapping):
            raise KeystoreError("Missing keystore boxes")
        try:
            wrapped_nonce = b64d(wrapped.get("nonce"))
            wrapped_ct = b64d(wrapped.get("ciphertext"))
        except ValueError as exc:
            raise KeystoreError("Invalid wrapped master box") from exc

        if (passphrase is None) == (recovery_key is None):
            raise ValueError("Provide either passphrase or recovery_key to unlock a keystore")
        if passphrase is not None:
            try:
                kek = derive_kek(passphrase, salt, iterations=iterations)
            except ValueError as exc:
                raise AuthenticationError("Invalid passphrase") from exc
            try:
                master_key = aead_decrypt(kek, wrapped_nonce, wrapped_ct, aad=_MASTER_AAD)
            except DecryptionError as exc:
                raise AuthenticationError("Wrong passphrase or corrupted keystore") from exc
        else:
            master_key = decode_recovery_key(recovery_key or "")

        try:
            payload_nonce = b64d(payload_box.get("nonce"))
            payload_ct = b64d(payload_box.get("ciphertext"))
            plaintext = aead_decrypt(master_key, payload_nonce, payload_ct, aad=_PAYLOAD_AAD)
            payload = json.loads(plaintext.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, DecryptionError) as exc:
            if passphrase is None:
                raise AuthenticationError("Wrong recovery key or corrupted keystore") from exc
            raise KeystoreError("Corrupted keystore payload") from exc
        if not isinstance(payload, Mapping):
            raise KeystoreError("Invalid keystore payload")
        try:
            identity = DeviceIdentity.from_private_dict(payload.get("device"))
            epoch_map = payload.get("epoch_keys")
            if not isinstance(epoch_map, Mapping) or not epoch_map:
                raise KeystoreError("Missing epoch keys")
            epoch_keys: dict[int, bytes] = {}
            for epoch_text, key_text in epoch_map.items():
                if not isinstance(epoch_text, str) or not epoch_text.isdigit():
                    raise KeystoreError("Invalid epoch key identifier")
                epoch_keys[int(epoch_text)] = _validate_key(b64d(key_text), label="epoch key")
            created_at = payload.get("created_at")
            if type(created_at) is not int:
                raise KeystoreError("Invalid keystore timestamp")
        except (ValueError, TypeError, KeystoreError) as exc:
            if isinstance(exc, KeystoreError):
                raise
            raise KeystoreError("Invalid keystore payload fields") from exc
        return cls(
            vault_id=payload.get("vault_id"),
            identity=identity,
            master_key=master_key,
            epoch_keys=epoch_keys,
            kdf_salt=salt,
            kdf_iterations=iterations,
            created_at=created_at,
            wrapped_master=wrapped,
            payload_box=payload_box,
        )

    def save(self, path: Path) -> None:
        target = Path(path)
        with private_output(target, "w") as handle:
            handle.write(canonical_json(self.to_dict()).decode("utf-8"))

    @classmethod
    def load(
        cls,
        path: Path,
        *,
        passphrase: Optional[str] = None,
        recovery_key: Optional[str] = None,
    ) -> "KeyStore":
        target = Path(path)
        try:
            with open_private_input(target, mode="r") as handle:
                data = json.load(handle)
        except FileNotFoundError as exc:
            raise KeystoreError("Keystore not found") from exc
        except json.JSONDecodeError as exc:
            raise KeystoreError("Corrupted keystore JSON") from exc
        return cls.unlock(data, passphrase=passphrase, recovery_key=recovery_key)


__all__ = [
    "AuthenticationError",
    "DEFAULT_PBKDF2_ITERATIONS",
    "DecryptionError",
    "DeviceIdentity",
    "IDENTITY_SCHEMA",
    "KEYSTORE_SCHEMA",
    "KEY_LEN",
    "KeystoreError",
    "KeyStore",
    "NONCE_LEN",
    "PublicIdentity",
    "SCHEMA_VERSION",
    "SALT_LEN",
    "SignatureError",
    "StateError",
    "SyncCryptoError",
    "SyncError",
    "aead_decrypt",
    "aead_encrypt",
    "b64d",
    "b64e",
    "canonical_json",
    "decode_recovery_key",
    "derive_grant_tag",
    "derive_kek",
    "derive_subkey",
    "encode_recovery_key",
    "make_device_id",
    "new_key",
    "new_nonce",
    "seal_to",
    "validate_vault_id",
    "verify_signature",
]
