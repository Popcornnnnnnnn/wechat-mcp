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

import struct

from wechat_mcp.db import sns_crypto


def test_isaac64_reference_vector():
    rng = sns_crypto.Isaac64(0, rounds=1)
    assert rng.next64() == 0xF67DFBA498E4937C
    assert rng.next64() == 0x84A5066A9204F380
    assert rng.next64() == 0xFEE34BD5F5514DBB


def test_keystream_is_big_endian():
    rng = sns_crypto.Isaac64(123456)
    first = rng.next64()
    assert sns_crypto.keystream(123456, 8) == struct.pack(">Q", first)


def test_decrypt_roundtrip():
    plain = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 3
    encrypted = sns_crypto.decrypt(plain, 9582828648172248965)
    assert encrypted != plain
    assert sns_crypto.decrypt(encrypted, 9582828648172248965) == plain


def test_video_only_encrypts_prefix():
    plain = bytes(range(256)) * 2000  # 512000 bytes
    encrypted = sns_crypto.decrypt(plain, 42, video=True)
    assert encrypted[: sns_crypto.VIDEO_ENCRYPTED_BYTES] != plain[: sns_crypto.VIDEO_ENCRYPTED_BYTES]
    assert encrypted[sns_crypto.VIDEO_ENCRYPTED_BYTES :] == plain[sns_crypto.VIDEO_ENCRYPTED_BYTES :]


def test_sniff_image():
    assert sns_crypto.sniff_image(b"\xff\xd8\xff\xe0") == "jpg"
    assert sns_crypto.sniff_image(b"\x89PNG\r\n\x1a\n") == "png"
    assert sns_crypto.sniff_image(b"RIFF\x00\x00\x00\x00WEBP") == "webp"
    assert sns_crypto.sniff_image(b"not-an-image") is None
