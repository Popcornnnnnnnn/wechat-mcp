# Copyright (C) 2026 wechat-mcp contributors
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

"""Pure-Python SQLCipher 4 AES-256-CBC decryption and encryption engine."""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import logging
import os
import re
import struct
from pathlib import Path
from typing import Optional, Union

from wechat_mcp.private_files import private_output

logger = logging.getLogger("wechat_mcp.crypto.decrypt")

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"
_CHUNK_PAGES = 256
_HEX_KEY_RE = re.compile(r"[0-9a-fA-F]{64}")
_PACK_LE_U32 = struct.Struct("<I").pack

try:
    from Crypto.Cipher import AES

    def _aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return cipher.decrypt(ciphertext)

    def _aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return cipher.encrypt(plaintext)

except ImportError:  # pragma: no cover
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def _aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    def _aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        return encryptor.update(plaintext) + encryptor.finalize()


def _validate_page_params(page_size: int, reserve: int) -> None:
    """Validate SQLCipher page size and reserve constraints."""
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size <= 0:
        raise ValueError(f"Invalid page_size: {page_size}")
    if isinstance(reserve, bool) or not isinstance(reserve, int) or reserve < IV_SZ + HMAC_SZ:
        raise ValueError(f"Invalid reserve {reserve}: must be >= {IV_SZ + HMAC_SZ}")
    if page_size <= reserve + SALT_SZ or (page_size - reserve - SALT_SZ) % 16 != 0:
        raise ValueError(
            f"Invalid page_size/reserve ({page_size}, {reserve}): "
            f"(page_size - reserve - {SALT_SZ}) must be positive and a multiple of 16"
        )


def _coerce_enc_key(enc_key: Union[bytes, str]) -> Optional[bytes]:
    """Validate and decode a 32-byte key or strict 64-char hex key."""
    if isinstance(enc_key, str):
        if not _HEX_KEY_RE.fullmatch(enc_key):
            return None
        return bytes.fromhex(enc_key)
    if isinstance(enc_key, (bytes, bytearray)):
        key_bytes = bytes(enc_key)
        return key_bytes if len(key_bytes) == KEY_SZ else None
    return None


def derive_mac_key(enc_key: bytes, salt: bytes) -> bytes:
    """Derive SQLCipher 4 HMAC-SHA512 key using PBKDF2 (iterations=2, dklen=32)."""
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)


def _verify_page_hmac_raw(
    page_data: bytes,
    pgno: int,
    mac_key: bytes,
    page_size: int,
    reserve: int,
) -> bool:
    if pgno < 1 or len(page_data) != page_size:
        return False
    hmac_start = page_size - reserve + IV_SZ
    stored_hmac = page_data[hmac_start : hmac_start + HMAC_SZ]
    data = page_data[SALT_SZ:hmac_start] if pgno == 1 else page_data[:hmac_start]
    hm = hmac_mod.new(mac_key, data, hashlib.sha512)
    hm.update(_PACK_LE_U32(pgno))
    return hmac_mod.compare_digest(hm.digest(), stored_hmac)


def _decrypt_page_raw(
    enc_key: bytes,
    page_data: bytes,
    pgno: int,
    page_size: int,
    reserve: int,
    pad_zeros: Optional[bytes] = None,
) -> bytes:
    if pgno < 1 or len(page_data) != page_size:
        raise ValueError(f"Expected {page_size}-byte page for pgno={pgno}, got {len(page_data)}")
    iv_start = page_size - reserve
    iv = page_data[iv_start : iv_start + IV_SZ]
    pad = pad_zeros if pad_zeros is not None else (b"\x00" * reserve)
    if pgno == 1:
        ciphertext = page_data[SALT_SZ:iv_start]
        decrypted = _aes_cbc_decrypt(enc_key, iv, ciphertext)
        return SQLITE_HDR + decrypted + pad
    ciphertext = page_data[:iv_start]
    decrypted = _aes_cbc_decrypt(enc_key, iv, ciphertext)
    return decrypted + pad


def verify_page1_hmac(
    page1: bytes,
    enc_key: bytes,
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> bool:
    """Verify SQLCipher 4 Page 1 HMAC checksum. Returns True if key is valid."""
    _validate_page_params(page_size, reserve)
    if len(page1) != page_size:
        return False
    salt = page1[:SALT_SZ]
    mac_key = derive_mac_key(enc_key, salt)
    return _verify_page_hmac_raw(page1, 1, mac_key, page_size, reserve)


def verify_page_hmac(
    page_data: bytes,
    pgno: int,
    mac_key: bytes,
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> bool:
    """Verify SQLCipher 4 HMAC checksum for arbitrary page."""
    _validate_page_params(page_size, reserve)
    return _verify_page_hmac_raw(page_data, pgno, mac_key, page_size, reserve)


def decrypt_page(
    enc_key: bytes,
    page_data: bytes,
    pgno: int,
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> bytes:
    """Decrypt single SQLCipher page to standard SQLite page with reserve padding."""
    _validate_page_params(page_size, reserve)
    return _decrypt_page_raw(enc_key, page_data, pgno, page_size, reserve)


def encrypt_page(
    enc_key: bytes,
    mac_key: bytes,
    page_data: bytes,
    pgno: int,
    salt: Optional[bytes] = None,
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> bytes:
    """Encrypt single SQLite page to SQLCipher 4 page (used for test fixtures)."""
    _validate_page_params(page_size, reserve)
    if pgno < 1:
        raise ValueError(f"Invalid page number: {pgno}")
    if len(page_data) != page_size:
        raise ValueError(f"Expected {page_size}-byte page, got {len(page_data)}")

    iv = os.urandom(IV_SZ)
    body_end = page_size - reserve
    pad = b"\x00" * (reserve - IV_SZ - HMAC_SZ)
    if pgno == 1:
        actual_salt = os.urandom(SALT_SZ) if salt is None else salt
        if len(actual_salt) != SALT_SZ:
            raise ValueError(f"Invalid salt length: {len(actual_salt)} (expected {SALT_SZ})")
        to_encrypt = page_data[SALT_SZ:body_end]
        ciphertext = _aes_cbc_encrypt(enc_key, iv, to_encrypt)
        hm = hmac_mod.new(mac_key, ciphertext + iv, hashlib.sha512)
        hm.update(_PACK_LE_U32(1))
        return actual_salt + ciphertext + iv + hm.digest() + pad
    to_encrypt = page_data[:body_end]
    ciphertext = _aes_cbc_encrypt(enc_key, iv, to_encrypt)
    hm = hmac_mod.new(mac_key, ciphertext + iv, hashlib.sha512)
    hm.update(_PACK_LE_U32(pgno))
    return ciphertext + iv + hm.digest() + pad


def decrypt_database(
    db_path: Union[str, Path],
    output_path: Union[str, Path],
    enc_key: Union[bytes, str],
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> bool:
    """Decrypt entire SQLCipher database to standard unencrypted SQLite.

    Returns True on success, False if file invalid or key incorrect.
    """
    _validate_page_params(page_size, reserve)

    path = Path(db_path)
    if not path.is_file():
        logger.warning("Database file not found: %s", db_path)
        return False

    file_size = path.stat().st_size
    if file_size < page_size:
        logger.warning("Database file too small: %d bytes (minimum %d)", file_size, page_size)
        return False

    if file_size % page_size != 0:
        logger.warning(
            "Database file size %d is not a multiple of %d (rejecting partial/truncated DB)",
            file_size,
            page_size,
        )
        return False

    key_bytes = _coerce_enc_key(enc_key)
    if key_bytes is None:
        logger.warning("Invalid key format or length (expected 32 bytes or 64-char hex)")
        return False

    expected_pages = file_size // page_size
    dst = Path(output_path)
    chunk_bytes = _CHUNK_PAGES * page_size
    pad_zeros = b"\x00" * reserve
    iv_start = page_size - reserve
    hmac_start = iv_start + IV_SZ
    hmac_end = hmac_start + HMAC_SZ

    try:
        with open(path, "rb") as fin:
            page1 = fin.read(page_size)
            if len(page1) != page_size:
                return False

            salt = page1[:SALT_SZ]
            mac_key = derive_mac_key(key_bytes, salt)
            if not _verify_page_hmac_raw(page1, 1, mac_key, page_size, reserve):
                logger.warning("Page 1 HMAC verification failed for %s (wrong key or corrupted)", path)
                return False

            hmac_new = hmac_mod.new
            sha512 = hashlib.sha512
            compare_digest = hmac_mod.compare_digest
            pack_u32 = _PACK_LE_U32
            aes_decrypt = _aes_cbc_decrypt

            with private_output(dst, "wb") as fout:
                dec_p1 = _decrypt_page_raw(key_bytes, page1, 1, page_size, reserve, pad_zeros)
                out_pages = [dec_p1]
                pgno = 2
                pages_read = 1

                while True:
                    chunk = fin.read(chunk_bytes)
                    if not chunk:
                        break
                    chunk_len = len(chunk)
                    if chunk_len % page_size != 0:
                        raise ValueError(
                            f"Partial trailing read of {chunk_len} bytes (expected multiple of {page_size})"
                        )
                    mv = memoryview(chunk)
                    for offset in range(0, chunk_len, page_size):
                        page_view = mv[offset : offset + page_size]
                        hm = hmac_new(mac_key, page_view[:hmac_start], sha512)
                        hm.update(pack_u32(pgno))
                        if not compare_digest(hm.digest(), page_view[hmac_start:hmac_end]):
                            raise ValueError(f"Page {pgno} HMAC verification failed (corrupted page)")
                        iv = bytes(page_view[iv_start:hmac_start])
                        ciphertext = bytes(page_view[:iv_start])
                        out_pages.append(aes_decrypt(key_bytes, iv, ciphertext) + pad_zeros)
                        pgno += 1
                        pages_read += 1

                    fout.write(b"".join(out_pages))
                    out_pages.clear()

                if out_pages:
                    fout.write(b"".join(out_pages))

                if pages_read != expected_pages:
                    raise ValueError(
                        f"Read {pages_read} pages, expected {expected_pages} pages"
                    )

        return True

    except Exception as e:
        logger.error("Error decrypting %s: %s", path, e)
        return False


def encrypt_database(
    plain_path: Union[str, Path],
    enc_path: Union[str, Path],
    enc_key: Union[bytes, str],
    salt: Optional[bytes] = None,
    page_size: int = PAGE_SZ,
    reserve: int = RESERVE_SZ,
) -> None:
    """Encrypt plain SQLite DB with reserve bytes to SQLCipher 4 format (for synthetic tests)."""
    _validate_page_params(page_size, reserve)

    key_bytes = _coerce_enc_key(enc_key)
    if key_bytes is None:
        raise ValueError("Invalid key format or length (expected 32 bytes or 64-char hex)")

    actual_salt = os.urandom(SALT_SZ) if salt is None else bytes(salt)
    if len(actual_salt) != SALT_SZ:
        raise ValueError(f"Invalid salt length: {len(actual_salt)} (expected {SALT_SZ})")

    src = Path(plain_path)
    dst = Path(enc_path)

    with open(src, "rb") as fin:
        plain_bytes = fin.read()

    if len(plain_bytes) < page_size or len(plain_bytes) % page_size != 0:
        raise ValueError(
            f"Plaintext DB size {len(plain_bytes)} must be >= {page_size} and a multiple of {page_size}"
        )

    mac_key = derive_mac_key(key_bytes, actual_salt)
    total_pages = len(plain_bytes) // page_size

    with private_output(dst, "wb") as fout:
        batch = []
        for pgno in range(1, total_pages + 1):
            page = plain_bytes[(pgno - 1) * page_size : pgno * page_size]
            batch.append(
                encrypt_page(
                    key_bytes,
                    mac_key,
                    page,
                    pgno,
                    salt=actual_salt if pgno == 1 else None,
                    page_size=page_size,
                    reserve=reserve,
                )
            )
            if len(batch) >= _CHUNK_PAGES:
                fout.write(b"".join(batch))
                batch.clear()
        if batch:
            fout.write(b"".join(batch))
