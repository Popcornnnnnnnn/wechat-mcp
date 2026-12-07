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

"""WeChat Moments (朋友圈) media decryption.

Moments CDN responses with ``X-Enc: 1`` are XOR-encrypted with an ISAAC-64
keystream seeded by the post's ``key`` value. Images encrypt the whole payload;
videos encrypt only the first 128 KiB.

ISAAC-64 is Bob Jenkins' public-domain CSPRNG. WeChat initialises it with the
seed as a single 64-bit word and performs the reference implementation's two
mixing passes, then consumes the 256-word pool in reverse order, emitting each
word big-endian.
"""

from __future__ import annotations

import struct

_MASK = (1 << 64) - 1

# a..h pre-mixed with the golden-ratio constant, from the reference ISAAC-64.
_PREMIX = (
    0x647C4677A2884B7C,
    0xB9F8B322C73AC862,
    0x8C0EA5053D4712A0,
    0xB29B2E824A595524,
    0x82F053DB8355E0CE,
    0x48FE4A0FA5A09315,
    0xAE985BF2CBFC89ED,
    0x98F5704F6C44C0AB,
)

VIDEO_ENCRYPTED_BYTES = 128 * 1024

_IMAGE_MAGIC = (
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"wxgf", "wxgf"),
)


def _mix(a: int, b: int, c: int, d: int, e: int, f: int, g: int, h: int):
    a = (a - e) & _MASK; f ^= h >> 9;   h = (h + a) & _MASK
    b = (b - f) & _MASK; g ^= (a << 9) & _MASK;  a = (a + b) & _MASK
    c = (c - g) & _MASK; h ^= b >> 23;  b = (b + c) & _MASK
    d = (d - h) & _MASK; a ^= (c << 15) & _MASK; c = (c + d) & _MASK
    e = (e - a) & _MASK; b ^= d >> 14;  d = (d + e) & _MASK
    f = (f - b) & _MASK; c ^= (e << 20) & _MASK; e = (e + f) & _MASK
    g = (g - c) & _MASK; d ^= f >> 17;  f = (f + g) & _MASK
    h = (h - d) & _MASK; e ^= (g << 14) & _MASK; g = (g + h) & _MASK
    return a, b, c, d, e, f, g, h


class Isaac64:
    def __init__(self, seed: int, rounds: int = 2) -> None:
        mem = [0] * 256
        mem[0] = int(seed) & _MASK
        a, b, c, d, e, f, g, h = _PREMIX
        for _ in range(rounds):
            for i in range(0, 256, 8):
                a = (a + mem[i]) & _MASK
                b = (b + mem[i + 1]) & _MASK
                c = (c + mem[i + 2]) & _MASK
                d = (d + mem[i + 3]) & _MASK
                e = (e + mem[i + 4]) & _MASK
                f = (f + mem[i + 5]) & _MASK
                g = (g + mem[i + 6]) & _MASK
                h = (h + mem[i + 7]) & _MASK
                a, b, c, d, e, f, g, h = _mix(a, b, c, d, e, f, g, h)
                mem[i], mem[i + 1], mem[i + 2], mem[i + 3] = a, b, c, d
                mem[i + 4], mem[i + 5], mem[i + 6], mem[i + 7] = e, f, g, h
        self.mem = mem
        self.a = 0
        self.b = 0
        self.c = 0
        self._words: list[int] = []
        self._pos = 256

    def _generate(self) -> None:
        mem = self.mem
        c = (self.c + 1) & _MASK
        a = self.a
        b = (self.b + c) & _MASK
        words = [0] * 256
        mixes = (
            lambda x: (~(x ^ ((x << 21) & _MASK))) & _MASK,
            lambda x: x ^ (x >> 5),
            lambda x: x ^ ((x << 12) & _MASK),
            lambda x: x ^ (x >> 33),
        )
        for phase in range(2):
            m = 0 if phase == 0 else 128
            m2 = 128 if phase == 0 else 0
            for i in range(0, 128, 4):
                for j in range(4):
                    base = i + j
                    x = mem[base + m]
                    a = (mixes[j](a) + mem[base + m2]) & _MASK
                    y = (a + b + mem[(x >> 3) & 255]) & _MASK
                    mem[base + m] = y
                    b = (x + mem[(y >> 11) & 255]) & _MASK
                    words[base + (0 if phase == 0 else 128)] = b
        self.a = a
        self.b = b
        self.c = c
        self._words = words
        self._pos = 0

    def next64(self) -> int:
        if self._pos >= 256:
            self._generate()
        value = self._words[255 - self._pos]
        self._pos += 1
        return value


def keystream(seed: int, length: int) -> bytes:
    rng = Isaac64(seed)
    out = bytearray(length)
    filled = 0
    while filled < length:
        word = struct.pack(">Q", rng.next64())
        chunk = min(8, length - filled)
        out[filled : filled + chunk] = word[:chunk]
        filled += chunk
    return bytes(out)


def decrypt(data: bytes, key: int | str, *, video: bool = False) -> bytes:
    """XOR ``data`` with WeChat's ISAAC-64 keystream."""
    if isinstance(key, bool) or key is None:
        raise ValueError("Invalid ISAAC-64 seed key")
    try:
        seed = int(key)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid ISAAC-64 seed key") from exc
    if not data:
        return b""
    limit = min(len(data), VIDEO_ENCRYPTED_BYTES) if video else len(data)
    stream = keystream(seed, limit)
    xored = (
        int.from_bytes(data[:limit], "little") ^ int.from_bytes(stream, "little")
    ).to_bytes(limit, "little")
    if limit == len(data):
        return xored
    return xored + data[limit:]


def sniff_image(data: bytes) -> str | None:
    for magic, ext in _IMAGE_MAGIC:
        if data.startswith(magic):
            return ext
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[4:8] == b"ftyp":
        brand = data[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"mif1"):
            return "heic"
        return "mp4"
    return None
