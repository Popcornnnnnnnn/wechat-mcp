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

"""Shared SQLCipher/WCDB codec_ctx layout constants and key-candidate recovery."""
from __future__ import annotations

import struct
from typing import List, Optional, Set

from chatvault_mcp.crypto.decrypt import KEY_SZ, SALT_SZ

# SQLCipher 4 / WCDB codec_ctx invariant header fields before key/cipher_ctx pointers:
# kdf_salt_sz=16, key_sz=32, iv_sz=16, hmac_salt_sz=16, page_sz=4096, keyspec_sz=99,
# reserve_sz=80, hmac_sz=64.
CODEC_CTX_SIG = struct.pack("<8I", 16, 32, 16, 16, 4096, 99, 80, 64)


def recover_codec_key_candidates(
    raw_key: bytes,
    raw_keyspec: Optional[bytes],
    salt_bytes: bytes,
) -> List[bytes]:
    """Recover unmasked and WCDB 32-byte XOR-masked SQLCipher key candidates."""
    candidates: List[bytes] = []
    seen: Set[bytes] = set()

    def _add(cand: bytes) -> None:
        if len(cand) == KEY_SZ and cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    _add(raw_key)

    if raw_keyspec is not None and len(raw_keyspec) >= 99 and len(salt_bytes) == SALT_SZ:
        ks_slice = raw_keyspec[:99]
        salt_low = salt_bytes.hex().lower().encode("ascii")
        # keyspec[66:98] holds the 32 ASCII hex bytes of kdf_salt across all residues mod 32.
        for salt_ascii in (salt_low, salt_low.upper()):
            mask = bytearray(KEY_SZ)
            for i in range(KEY_SZ):
                mask[(66 + i) % KEY_SZ] = ks_slice[66 + i] ^ salt_ascii[i]
            mask_bytes = bytes(mask)
            unmasked_ks = bytes(ks_slice[i] ^ mask_bytes[i % KEY_SZ] for i in range(99))
            if (
                unmasked_ks.startswith(b"x'")
                and unmasked_ks.endswith(b"'")
                and unmasked_ks[66:98].lower() == salt_low
            ):
                if len(raw_key) == KEY_SZ:
                    _add(bytes(raw_key[i] ^ mask_bytes[i] for i in range(KEY_SZ)))
                try:
                    _add(bytes.fromhex(unmasked_ks[2:66].decode("ascii")))
                except ValueError:
                    pass

    return candidates
