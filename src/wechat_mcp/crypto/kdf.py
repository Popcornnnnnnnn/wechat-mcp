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

"""Pure cross-platform SQLCipher 4 key derivation and safe database page-1 helpers."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Optional, Union

from wechat_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ

SQLCIPHER4_PBKDF2_ITERATIONS = 256_000
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_passphrase_bytes(raw: Union[str, bytes, bytearray]) -> bytes:
    """Parse a 32-byte passphrase from raw bytes or an optional-0x 64-char hex string."""
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) != KEY_SZ:
            raise ValueError(f"Passphrase must be {KEY_SZ} raw bytes (got {len(raw_bytes)})")
        return raw_bytes

    if isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        if not _HEX_64_RE.fullmatch(cleaned):
            raise ValueError(
                "Passphrase hex string must be 64 hexadecimal characters (optionally 0x-prefixed)"
            )
        return bytes.fromhex(cleaned)

    raise ValueError("Passphrase must be 32 raw bytes or a 64-character hex string")


def derive_db_key_from_passphrase(passphrase: Union[bytes, str], salt: bytes) -> bytes:
    """Derive a 32-byte SQLCipher 4 database encryption key via PBKDF2-HMAC-SHA512."""
    passphrase_bytes = parse_passphrase_bytes(passphrase)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_SZ:
        raise ValueError(f"Database salt must be exactly {SALT_SZ} bytes")
    return hashlib.pbkdf2_hmac(
        "sha512",
        passphrase_bytes,
        bytes(salt),
        SQLCIPHER4_PBKDF2_ITERATIONS,
        dklen=KEY_SZ,
    )


def _read_page1_safe(db_path: Path) -> Optional[bytes]:
    """Read the first 4096-byte page from a non-symlink regular database file."""
    if db_path.is_symlink():
        return None
    try:
        fd = os.open(
            db_path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0),
        )
    except OSError:
        return None
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size < PAGE_SZ:
                return None
            page1 = fh.read(PAGE_SZ)
            return page1 if len(page1) == PAGE_SZ else None
    except OSError:
        return None


def _resolve_contained_db(db_dir: Path, rel_path: str) -> Optional[Path]:
    """Resolve *rel_path* strictly inside *db_dir*, rejecting traversal and symlinks."""
    if not isinstance(rel_path, str) or not rel_path or "\\" in rel_path or "\x00" in rel_path:
        return None
    rel_p = Path(rel_path)
    if rel_p.is_absolute() or ".." in rel_p.parts:
        return None
    try:
        db_root = db_dir.resolve()
    except OSError:
        return None
    curr = db_dir
    for part in rel_p.parts:
        if part in ("", "."):
            continue
        curr = curr / part
        if curr.is_symlink():
            return None
    try:
        resolved = curr.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(db_root):
        return None
    return curr


read_page1_safe = _read_page1_safe
resolve_contained_db = _resolve_contained_db
