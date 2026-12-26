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

"""Issue #64 design spike: zero-knowledge encrypted multi-device delta sync."""
from __future__ import annotations

from chatvault_mcp.sync_e2e.crypto import (
    AuthenticationError,
    DEFAULT_PBKDF2_ITERATIONS,
    DecryptionError,
    DeviceIdentity,
    KEY_LEN,
    KeystoreError,
    KeyStore,
    PublicIdentity,
    SignatureError,
    StateError,
    SyncCryptoError,
    SyncError,
    aead_decrypt,
    aead_encrypt,
    b64d,
    b64e,
    canonical_json,
    decode_recovery_key,
    derive_grant_tag,
    derive_kek,
    derive_subkey,
    encode_recovery_key,
    new_key,
    validate_vault_id,
)
from chatvault_mcp.sync_e2e.engine import SyncEngine, SyncReport
from chatvault_mcp.sync_e2e.model import (
    DOMAIN_CONTROL,
    DOMAIN_KV,
    DOMAIN_RECEIPT,
    DOMAIN_WATERMARK,
    RECEIPT_STATE_RANK,
    build_grant,
    decrypt_changeset,
    encrypt_changeset,
    make_join_ticket,
    normalize_watermark_value,
    open_grant,
    open_grant_sealed,
    parse_join_ticket,
    verify_grant_payload,
)
from chatvault_mcp.sync_e2e.relay import FileRelay, MemoryRelay, Relay, RelayError, RelayRecord

__all__ = [
    "AuthenticationError",
    "DEFAULT_PBKDF2_ITERATIONS",
    "DOMAIN_CONTROL",
    "DOMAIN_KV",
    "DOMAIN_RECEIPT",
    "DOMAIN_WATERMARK",
    "DecryptionError",
    "DeviceIdentity",
    "FileRelay",
    "KEY_LEN",
    "KeystoreError",
    "KeyStore",
    "MemoryRelay",
    "PublicIdentity",
    "RECEIPT_STATE_RANK",
    "Relay",
    "RelayError",
    "RelayRecord",
    "SignatureError",
    "StateError",
    "SyncCryptoError",
    "SyncEngine",
    "SyncError",
    "SyncReport",
    "aead_decrypt",
    "aead_encrypt",
    "b64d",
    "b64e",
    "build_grant",
    "canonical_json",
    "decode_recovery_key",
    "decrypt_changeset",
    "derive_grant_tag",
    "derive_kek",
    "derive_subkey",
    "encode_recovery_key",
    "encrypt_changeset",
    "make_join_ticket",
    "new_key",
    "normalize_watermark_value",
    "open_grant",
    "open_grant_sealed",
    "parse_join_ticket",
    "validate_vault_id",
    "verify_grant_payload",
]
