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

"""Pure-Python + PyCryptodome media container decoders for WeChat 4.x.

Supports:
- Chat images: plain images, legacy single-byte XOR ``.dat``, WeChat 4.0 V1
  (``07 08 V1 08 07``), and WeChat 4.1+ V2 (``07 08 V2 08 07``) AES-128-ECB +
  XOR-tail ``.dat`` containers.
- Voice messages: SILK v3 (``\\x02#!SILK_V3`` / ``#!SILK_V3``) -> 16 kHz PCM WAV
  via optional ``pilk`` dependency, never modifying source bytes and never
  exposing keys in errors or metadata.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile
from typing import Any, Dict, Optional, Tuple, Union
import wave

from Crypto.Cipher import AES

from wechat_mcp.db.opus_audio import (
    OpusDecodeError,
    OpusUnavailableError,
    decode_opus_raw_to_wav,
    is_opus_raw_v1,
)
from wechat_mcp.private_files import private_output

try:
    import pilk
except ImportError:  # pragma: no cover - tested via monkeypatch
    pilk = None  # type: ignore[assignment]

V1_MAGIC = b"\x07\x08V1\x08\x07"
V2_MAGIC = b"\x07\x08V2\x08\x07"
# Fixed public WeChat 4.0 V1 image key (md5("0")[:16]), not a user secret.
V1_AES_KEY = b"cfcd208495d565ef"

MAX_MEDIA_BYTES = 50 * 1024 * 1024  # 50 MiB safety limit for image decode
MAX_AUDIO_BYTES = 10 * 1024 * 1024  # 10 MiB safety limit for SILK decode
MAX_PCM_BYTES = 64 * 1024 * 1024  # 64 MiB safety limit for decoded PCM output
_MIN_SAMPLE_RATE = 8000
_MAX_SAMPLE_RATE = 192000

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_PNG_IEND = b"\x49\x45\x4e\x44\xae\x42\x60\x82"

_PLAIN_MAGICS: Tuple[Tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "JPEG"),
    (_PNG_MAGIC, "PNG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"BM", "BMP"),
    (b"wxgf", "WXGF"),
)


class MediaDecodeError(ValueError):
    """Raised when a local media container cannot be decoded safely."""


class ImageKeyRequiredError(MediaDecodeError):
    """Raised when V1/V2 DAT decoding needs a key that is missing or cannot be inferred."""


class AudioDecoderUnavailableError(RuntimeError):
    """Raised when optional SILK audio decoding support (pilk) is unavailable."""


def sniff_plain_image_format(data: bytes) -> Optional[str]:
    """Identify plain image format from magic header bytes."""
    for magic, name in _PLAIN_MAGICS:
        if data.startswith(magic):
            return name
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def detect_dat_container(data: bytes) -> str:
    """Classify a chat image buffer as ``plain``, ``dat_v1``, ``dat_v2``, or ``dat_xor``."""
    if data.startswith(V2_MAGIC):
        return "dat_v2"
    if data.startswith(V1_MAGIC):
        return "dat_v1"
    if sniff_plain_image_format(data) is not None:
        return "plain"
    return "dat_xor"


def parse_aes_key(key: Optional[Union[str, bytes]]) -> Optional[bytes]:
    """Normalize a 16-byte raw/ASCII or 32-char hex AES-128 key without echoing it."""
    if key is None:
        return None
    if isinstance(key, bytes):
        if len(key) == 16:
            return key
        try:
            text = key.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise MediaDecodeError("Invalid image AES key byte length") from exc
    elif isinstance(key, str):
        text = key.strip()
    else:
        raise MediaDecodeError("Invalid image AES key type")

    if not text:
        return None
    if len(text) == 16:
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise MediaDecodeError("Invalid characters in image AES key") from exc
    if len(text) == 32:
        try:
            return bytes.fromhex(text)
        except ValueError as exc:
            raise MediaDecodeError("Invalid hex characters in image AES key") from exc
    raise MediaDecodeError("Invalid image AES key length; expected 16 bytes or 32 hex chars")


def detect_legacy_xor_key(data: bytes) -> Optional[int]:
    """Infer 1-byte XOR key from legacy encrypted image headers."""
    if len(data) < 3:
        return None
    candidates = (
        (b"\xff\xd8\xff", 3),
        (b"\x89PNG", 4),
        (b"GIF8", 4),
        (b"RIFF", 4),
        (b"BM", 2),
    )
    for magic, width in candidates:
        if len(data) < width:
            continue
        xors = {data[i] ^ magic[i] for i in range(width)}
        if len(xors) == 1:
            return next(iter(xors))
    return None


def detect_tail_xor_key(tail: bytes, plain_head: bytes = b"") -> Optional[int]:
    """Infer 1-byte XOR key from standard image file trailers."""
    if not tail:
        return None
    fmt = sniff_plain_image_format(plain_head) if plain_head else None

    if (fmt in (None, "JPEG")) and len(tail) >= 2:
        x0 = tail[-2] ^ 0xFF
        x1 = tail[-1] ^ 0xD9
        if x0 == x1:
            return x0

    if (fmt in (None, "PNG")) and len(tail) >= 8:
        xors = {tail[-8 + i] ^ _PNG_IEND[i] for i in range(8)}
        if len(xors) == 1:
            return next(iter(xors))

    if (fmt in (None, "GIF")) and len(tail) >= 2:
        x0 = tail[-2] ^ 0x00
        x1 = tail[-1] ^ 0x3B
        if x0 == x1:
            return x0

    return None


_XOR_TABLES: Tuple[bytes, ...] = tuple(
    bytes(b ^ k for b in range(256)) for k in range(256)
)


def _xor_bytes(data: bytes, key: int) -> bytes:
    k = key & 0xFF
    if k == 0:
        return data
    return data.translate(_XOR_TABLES[k])


def _unpad_pkcs7(block: bytes, expected_len: int) -> bytes:
    if not block or len(block) % 16 != 0:
        raise MediaDecodeError("Corrupted AES ciphertext length in DAT container")
    pad = block[-1]
    if pad < 1 or pad > 16 or block[-pad:] != bytes([pad]) * pad:
        raise MediaDecodeError("AES decryption failed (wrong image AES key or corrupted DAT header)")
    unpadded = block[:-pad]
    if len(unpadded) != expected_len:
        raise MediaDecodeError("AES payload size mismatch in DAT container")
    return unpadded


def decode_dat_bytes(
    data: bytes,
    aes_key: Optional[Union[str, bytes]] = None,
    xor_key: Optional[int] = None,
) -> Tuple[bytes, str]:
    """Decode plain, legacy XOR, V1, or V2 DAT image bytes to a standard image buffer."""
    if not data:
        raise MediaDecodeError("Empty image payload")
    if len(data) > MAX_MEDIA_BYTES:
        raise MediaDecodeError("Media payload exceeds maximum decode size")

    container = detect_dat_container(data)
    if container == "plain":
        return data, container

    if container in ("dat_v1", "dat_v2"):
        if len(data) < 15:
            raise MediaDecodeError("Truncated V1/V2 DAT header")
        aes_size, xor_size = struct.unpack("<II", data[6:14])
        aes_enc_len = aes_size + (16 - (aes_size % 16)) if aes_size > 0 else 0
        if 15 + aes_enc_len + xor_size > len(data):
            raise MediaDecodeError("Invalid V1/V2 DAT section bounds")

        if container == "dat_v1":
            key_bytes = V1_AES_KEY
        else:
            key_bytes = parse_aes_key(aes_key)
            if key_bytes is None:
                raise ImageKeyRequiredError(
                    "V2 DAT image requires a configured AES key (WECHAT_IMAGE_AES_KEY or config.image_aes_key)"
                )

        if aes_enc_len > 0:
            cipher = AES.new(key_bytes, AES.MODE_ECB)
            decrypted_block = cipher.decrypt(data[15 : 15 + aes_enc_len])
            plain_head = _unpad_pkcs7(decrypted_block, aes_size)
        else:
            plain_head = b""

        mid_start = 15 + aes_enc_len
        mid_end = len(data) - xor_size if xor_size > 0 else len(data)
        raw_middle = data[mid_start:mid_end]

        if xor_size > 0:
            encrypted_tail = data[mid_end:]
            detected_tail_xk = detect_tail_xor_key(encrypted_tail, plain_head)
            xk = detected_tail_xk if detected_tail_xk is not None else xor_key
            if xk is None:
                raise ImageKeyRequiredError(
                    "Unable to auto-detect DAT XOR tail key; configure WECHAT_IMAGE_XOR_KEY"
                )
            plain_tail = _xor_bytes(encrypted_tail, xk)
        else:
            plain_tail = b""

        decoded = plain_head + raw_middle + plain_tail
        if sniff_plain_image_format(decoded) is None:
            raise MediaDecodeError("Decoded DAT output is not a recognized image format")
        return decoded, container

    # Legacy single-byte XOR .dat
    detected_legacy_xk = detect_legacy_xor_key(data)
    xk = detected_legacy_xk if detected_legacy_xk is not None else xor_key
    if xk is None:
        raise MediaDecodeError("Unrecognized DAT image container or missing XOR key")
    decoded = _xor_bytes(data, xk)
    if sniff_plain_image_format(decoded) is None:
        raise MediaDecodeError("Decoded legacy DAT output is not a recognized image format")
    return decoded, "dat_xor"


def parse_image_format_and_dimensions(data: bytes) -> Tuple[str, int, int]:
    """Return ``(format_name, width, height)`` from standard image bytes."""
    fmt = sniff_plain_image_format(data)
    if fmt is None:
        raise MediaDecodeError("Buffer is not a recognized image format")

    if fmt == "PNG" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return fmt, int(w), int(h)

    if fmt == "GIF" and len(data) >= 10:
        w, h = struct.unpack("<HH", data[6:10])
        return fmt, int(w), int(h)

    if fmt == "BMP" and len(data) >= 26:
        w, h = struct.unpack("<ii", data[18:26])
        return fmt, abs(int(w)), abs(int(h))

    if fmt == "WEBP" and len(data) >= 30:
        chunk = data[12:16]
        if chunk == b"VP8 " and len(data) >= 30:
            w, h = struct.unpack("<HH", data[26:30])
            return fmt, int(w & 0x3FFF), int(h & 0x3FFF)
        if chunk == b"VP8L" and len(data) >= 25:
            bits = struct.unpack("<I", data[21:25])[0]
            return fmt, int((bits & 0x3FFF) + 1), int(((bits >> 14) & 0x3FFF) + 1)
        if chunk == b"VP8X" and len(data) >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return fmt, w, h
        return fmt, 0, 0

    if fmt == "JPEG":
        pos = 2
        n = len(data)
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3,
            0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB,
            0xCD, 0xCE, 0xCF,
        }
        while pos < n:
            while pos < n and data[pos] != 0xFF:
                pos += 1
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0xD9, 0x00) or 0xD0 <= marker <= 0xD7:
                continue
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if marker in sof_markers and pos + 7 <= n:
                h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
                return fmt, int(w), int(h)
            if seg_len < 2:
                break
            pos += seg_len
        return fmt, 0, 0

    return fmt, 0, 0


def decode_silk_to_wav(
    silk_bytes: bytes,
    output_wav: Path,
    sample_rate: int = 16000,
) -> Dict[str, Any]:
    """Decode raw WeChat SILK v3 bytes into a private 16-bit mono PCM WAV file."""
    if not silk_bytes:
        raise MediaDecodeError("Empty SILK audio payload")
    if len(silk_bytes) > MAX_AUDIO_BYTES:
        raise MediaDecodeError("SILK payload exceeds maximum decode size")
    if not (silk_bytes.startswith(b"\x02#!SILK_V3") or silk_bytes.startswith(b"#!SILK_V3")):
        raise MediaDecodeError("Audio payload does not carry a valid SILK_V3 header")
    if pilk is None:
        raise AudioDecoderUnavailableError(
            "SILK decoder (pilk) is not installed; install optional dependency popcornnn-wechat-mcp[media]"
        )

    if isinstance(sample_rate, bool):
        raise ValueError("sample_rate must be an integer between 8000 and 192000")
    try:
        rate = int(sample_rate)
    except (TypeError, ValueError) as exc:
        raise ValueError("sample_rate must be an integer between 8000 and 192000") from exc
    if not (_MIN_SAMPLE_RATE <= rate <= _MAX_SAMPLE_RATE):
        raise ValueError("sample_rate must be between 8000 and 192000 Hz")

    with tempfile.TemporaryDirectory(prefix="wechat-silk-") as tmpdir:
        tmp_dir = Path(tmpdir)
        silk_file = tmp_dir / "input.silk"
        pcm_file = tmp_dir / "output.pcm"
        silk_file.write_bytes(silk_bytes)

        try:
            pilk.decode(str(silk_file), str(pcm_file), pcm_rate=rate)
        except Exception as exc:
            raise MediaDecodeError(f"Failed decoding SILK stream: {exc}") from exc

        if not pcm_file.is_file() or pcm_file.is_symlink():
            raise MediaDecodeError("SILK decoder produced empty PCM output")
        pcm_size = pcm_file.stat().st_size
        if pcm_size <= 0:
            raise MediaDecodeError("SILK decoder produced empty PCM output")
        if pcm_size > MAX_PCM_BYTES:
            raise MediaDecodeError("Decoded PCM payload exceeds maximum allowed size")

        usable_pcm = pcm_size - (pcm_size % 2)
        if usable_pcm <= 0:
            raise MediaDecodeError("SILK decoder produced truncated PCM frame")

        with private_output(output_wav, "wb") as out_fh:
            with wave.open(out_fh, "wb") as wav_writer:
                wav_writer.setnchannels(1)
                wav_writer.setsampwidth(2)
                wav_writer.setframerate(rate)
                remaining = usable_pcm
                with pcm_file.open("rb") as pcm_fh:
                    while remaining > 0:
                        chunk = pcm_fh.read(min(65536, remaining))
                        if not chunk:
                            break
                        wav_writer.writeframesraw(chunk)
                        remaining -= len(chunk)

    fd = os.open(
        output_wav,
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0),
    )
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise MediaDecodeError("WAV output is not a regular file")
        wav_size = st.st_size
        digest = hashlib.sha256()
        while chunk := fh.read(65536):
            digest.update(chunk)

    nframes = usable_pcm // 2
    duration_ms = int(round(nframes * 1000.0 / rate))
    return {
        "wav_path": str(output_wav),
        "duration_ms": duration_ms,
        "sample_rate": rate,
        "size": wav_size,
        "sha256": digest.hexdigest(),
    }


def decode_audio_to_wav(
    audio_bytes: bytes,
    output_wav: Path,
    sample_rate: int = 16000,
) -> Dict[str, Any]:
    """Decode SILK v3 or OPUS_RAW_V1 audio bytes into a private 16-bit mono PCM WAV file."""
    if is_opus_raw_v1(audio_bytes):
        try:
            result = dict(decode_opus_raw_to_wav(audio_bytes, output_wav, sample_rate=sample_rate))
        except OpusUnavailableError as exc:
            raise AudioDecoderUnavailableError(str(exc)) from exc
        except OpusDecodeError as exc:
            raise MediaDecodeError(str(exc)) from exc
        result["codec"] = "opus_raw_v1"
        return result

    result = dict(decode_silk_to_wav(audio_bytes, output_wav, sample_rate=sample_rate))
    result["codec"] = "silk_v3"
    return result
