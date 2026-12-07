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

"""WCDB message content decompression engine supporting zstandard, zlib, and bounded memory caps."""
from __future__ import annotations

import io
import logging
from typing import Any, Optional, Tuple
import zlib

try:
    import zstandard
except ImportError:
    zstandard = None

logger = logging.getLogger("wechat_mcp.db.decompress")

# Magic byte signatures
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZLIB_MAGIC = b"\x78"
_ZSTD_READ_CHUNK = 32 * 1024

# Maximum allowed size for decompressed text (256 KB)
MAX_CONTENT_BYTES: int = 256 * 1024

# WCDB column type compression flags
WCDB_CT_PLAIN: int = 0
WCDB_CT_ZSTD: int = 4


class ContentOverflowError(ValueError):
    """Decompressed payload exceeds bounded byte limit."""
    pass


class ContentDecodeError(ValueError):
    """Payload is corrupted or not valid UTF-8 text."""
    pass


def _drop_incomplete_utf8_tail(raw: bytes) -> bytes:
    if not raw:
        return raw
    n = len(raw)
    start = max(0, n - 4)
    i = n - 1
    while i >= start and (raw[i] & 0xC0) == 0x80:
        i -= 1
    if i < start:
        return raw
    lead = raw[i]
    if lead < 0x80:
        return raw
    if (lead & 0xE0) == 0xC0:
        expected = 2
    elif (lead & 0xF0) == 0xE0:
        expected = 3
    elif (lead & 0xF8) == 0xF0:
        expected = 4
    else:
        return raw
    if n - i < expected:
        return raw[:i]
    return raw


def truncate_utf8_bytes(value: str | bytes, max_bytes: int) -> str:
    """Truncate text or UTF-8 bytes to at most *max_bytes* UTF-8 bytes safely."""
    cap = max(1, int(max_bytes))
    raw = value.encode("utf-8", errors="replace") if isinstance(value, str) else value
    sliced = _drop_incomplete_utf8_tail(raw[:cap])
    decoded = sliced.decode("utf-8", errors="replace")
    while decoded and len(decoded.encode("utf-8")) > cap:
        decoded = decoded[:-1]
    return decoded


def _decompress_zlib_bounded(payload: bytes, cap: int, wbits: int) -> Tuple[bytes, bool]:
    dobj = zlib.decompressobj(wbits)
    out = dobj.decompress(payload, cap + 1)
    if len(out) > cap:
        return out[:cap], True
    tail = dobj.flush(cap + 1 - len(out))
    out += tail
    if len(out) > cap:
        return out[:cap], True
    if not dobj.eof:
        raise zlib.error("Incomplete zlib/deflate stream")
    return out, False


def _decompress_zlib_with_fallback(payload: bytes, cap: int) -> Tuple[bytes, bool]:
    try:
        return _decompress_zlib_bounded(payload, cap, zlib.MAX_WBITS)
    except Exception:
        return _decompress_zlib_bounded(payload, cap, -15)


def _validate_zstd_frames_bounded(
    dctx: "zstandard.ZstdDecompressor", payload: bytes, cap: int
) -> None:
    remaining = payload
    total = 0
    slice_sz = 4096
    while remaining:
        dobj = dctx.decompressobj()
        offset = 0
        while offset < len(remaining):
            chunk = remaining[offset : offset + slice_sz]
            offset += len(chunk)
            out = dobj.decompress(chunk)
            total += len(out)
            if total > cap:
                raise ContentOverflowError("Decompressed zstd stream exceeds bounded cap")
            if dobj.eof:
                remaining = dobj.unused_data + remaining[offset:]
                break
        else:
            if not dobj.eof:
                raise zstandard.ZstdError("Incomplete zstandard frame")
            remaining = dobj.unused_data
        if remaining and not remaining.startswith(ZSTD_MAGIC):
            raise zstandard.ZstdError("Unexpected trailing data after zstandard frame")


def _decompress_zstd_bounded(payload: bytes, cap: int) -> Tuple[bytes, bool]:
    dctx = zstandard.ZstdDecompressor()
    chunks: list[bytes] = []
    total = 0
    truncated = False
    with dctx.stream_reader(io.BytesIO(payload), read_across_frames=True) as reader:
        while True:
            chunk = reader.read(min(_ZSTD_READ_CHUNK, cap + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                truncated = True
                break

    if not truncated:
        _validate_zstd_frames_bounded(dctx, payload, cap)
        return b"".join(chunks), False
    return b"".join(chunks)[:cap], True


def decompress_content(
    content: Any,
    wc_ct: Optional[int] = None,
    compress_col: Optional[bytes] = None,
    max_bytes: int = MAX_CONTENT_BYTES,
) -> str:
    """Decompress WCDB message content from message_content or compress_content columns.

    Order of evaluation:
    1. Check compress_col (legacy zlib compressed column)
    2. If content is already str: truncate if over max_bytes, else return
    3. If content is bytes:
       a. Check ZSTD magic header or wc_ct == 4 -> decompress with zstandard
       b. Check ZLIB magic header (0x78) -> decompress with zlib / raw deflate
       c. Fallback to direct UTF-8 decode
    4. Safe fallback to [Decompression Failed] on corrupted data, or [Binary Data]
    """
    cap = max(1, int(max_bytes))

    # 1. Check legacy compress_content column
    if compress_col:
        try:
            decomp, truncated = _decompress_zlib_with_fallback(compress_col, cap)
            if truncated:
                return truncate_utf8_bytes(decomp, cap) + "... [TRUNCATED]"
            return decomp.decode("utf-8", errors="replace")
        except Exception:
            return "[Decompression Failed]"

    # 2. String payload
    if isinstance(content, str):
        encoded = content.encode("utf-8", errors="replace")
        if len(encoded) > cap:
            return truncate_utf8_bytes(encoded, cap) + "... [TRUNCATED]"
        return content

    # 3. None or empty
    if content is None or content == b"":
        return ""

    # 4. Bytes payload
    if isinstance(content, bytes):
        # 4a. Zstandard decompression
        if content.startswith(ZSTD_MAGIC) or wc_ct == WCDB_CT_ZSTD:
            if not zstandard:
                return "[Decompression Failed]"
            try:
                decomp, truncated = _decompress_zstd_bounded(content, cap)
                if truncated:
                    return truncate_utf8_bytes(decomp, cap) + "... [TRUNCATED]"
                return decomp.decode("utf-8", errors="replace")
            except Exception:
                return "[Decompression Failed]"

        # 4b. Zlib decompression
        if content.startswith(ZLIB_MAGIC):
            try:
                decomp, truncated = _decompress_zlib_with_fallback(content, cap)
                if truncated:
                    return truncate_utf8_bytes(decomp, cap) + "... [TRUNCATED]"
                return decomp.decode("utf-8", errors="replace")
            except Exception:
                return "[Decompression Failed]"

        # 4c. Plain UTF-8 bytes fallback
        try:
            decoded = content.decode("utf-8")
            if len(content) > cap:
                return truncate_utf8_bytes(content, cap) + "... [TRUNCATED]"
            return decoded
        except UnicodeDecodeError:
            return "[Binary Data]"

    return ""
