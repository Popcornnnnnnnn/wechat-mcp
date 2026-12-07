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

"""Offline derivation and verification of WeChat 4.1+ V2 DAT image keys."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Union

from Crypto.Cipher import AES

from wechat_mcp.db.media_crypto import (
    MAX_MEDIA_BYTES,
    V2_MAGIC,
    _unpad_pkcs7,
    detect_tail_xor_key,
    parse_aes_key,
    sniff_plain_image_format,
)

_KVCOMM_UIN_RE = re.compile(r"^key_(-?\d+)_.*\.statistic$")
_WXID_HASH_SUFFIX_RE = re.compile(r"^(.+)_[0-9a-fA-F]{4}$")
_MAX_SAMPLE_BYTES = 4 * 1024 * 1024


def verify_v2_image_aes_key(dat_bytes: bytes, aes_key: Union[str, bytes]) -> bool:
    """Return True iff *aes_key* cleanly decrypts a V2 DAT header to a known image format."""
    if not dat_bytes or len(dat_bytes) < 15 or not dat_bytes.startswith(V2_MAGIC):
        return False
    if len(dat_bytes) > MAX_MEDIA_BYTES:
        return False

    try:
        key_bytes = parse_aes_key(aes_key)
    except Exception:
        return False
    if key_bytes is None:
        return False

    aes_size, xor_size = struct.unpack("<II", dat_bytes[6:14])
    if aes_size <= 0:
        return False
    aes_enc_len = aes_size + (16 - (aes_size % 16))
    if 15 + aes_enc_len + xor_size > len(dat_bytes):
        return False

    try:
        plain_head = _unpad_pkcs7(
            AES.new(key_bytes, AES.MODE_ECB).decrypt(dat_bytes[15 : 15 + aes_enc_len]),
            aes_size,
        )
    except Exception:
        return False

    return sniff_plain_image_format(plain_head) is not None


def _extract_v2_tail_xor(dat_bytes: bytes, aes_key: Union[str, bytes]) -> Optional[int]:
    """Try inferring the V2 tail XOR byte from one sample once the AES key is known."""
    if len(dat_bytes) < 15 or not dat_bytes.startswith(V2_MAGIC):
        return None
    aes_size, xor_size = struct.unpack("<II", dat_bytes[6:14])
    if aes_size <= 0 or xor_size <= 0:
        return None
    aes_enc_len = aes_size + (16 - (aes_size % 16))
    if 15 + aes_enc_len + xor_size > len(dat_bytes):
        return None
    try:
        key_bytes = parse_aes_key(aes_key)
        if key_bytes is None:
            return None
        plain_head = _unpad_pkcs7(
            AES.new(key_bytes, AES.MODE_ECB).decrypt(dat_bytes[15 : 15 + aes_enc_len]),
            aes_size,
        )
    except Exception:
        return None
    return detect_tail_xor_key(dat_bytes[-xor_size:], plain_head)


def collect_v2_dat_samples(
    wechat_base_dir: Path,
    max_samples: int = 5,
    max_scan: int = 400,
    max_dirs: int = 200,
) -> List[bytes]:
    """Bounded read-only scan for local V2 DAT image files without following symlinks."""
    base = Path(wechat_base_dir)
    search_root = base / "msg" / "attach"
    if not search_root.is_dir():
        search_root = base
    if not search_root.is_dir():
        return []

    samples: List[bytes] = []
    scanned = 0
    dirs_visited = 0
    for root, dirs, files in os.walk(search_root, followlinks=False):
        dirs_visited += 1
        if dirs_visited > max_dirs:
            return samples
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        for name in sorted(files):
            if not name.endswith(".dat"):
                continue
            scanned += 1
            if scanned > max_scan:
                return samples
            fp = Path(root) / name
            if fp.is_symlink():
                continue
            try:
                sz = fp.stat().st_size
                if sz < 128 or sz > _MAX_SAMPLE_BYTES:
                    continue
                with fp.open("rb") as fh:
                    head = fh.read(len(V2_MAGIC))
                    if head != V2_MAGIC:
                        continue
                    fh.seek(0)
                    samples.append(fh.read())
                if len(samples) >= max_samples:
                    return samples
            except OSError:
                continue
    return samples


def discover_kvcomm_uins(wechat_base_dir: Path) -> List[str]:
    """Collect candidate account uin integers from WeChat kvcomm statistic filenames."""
    base = Path(wechat_base_dir)
    search_roots: List[Path] = []
    if base.parent.name == "xwechat_files":
        docs_dir = base.parent.parent
        for rel in ("app_data/net/kvcomm", "app_data/kvcomm", "ilink/kvcomm"):
            cand = docs_dir / rel
            if cand.is_dir():
                search_roots.append(cand)
    for extra in (base / "kvcomm", base.parent / "all_users" / "kvcomm"):
        if extra.is_dir() and extra not in search_roots:
            search_roots.append(extra)

    raw_uins: List[str] = []
    seen: set[str] = set()
    for root in search_roots:
        try:
            for dirpath, _dirs, files in os.walk(root, followlinks=False):
                for name in sorted(files):
                    m = _KVCOMM_UIN_RE.match(name)
                    if not m:
                        continue
                    u = m.group(1)
                    if u not in seen:
                        seen.add(u)
                        raw_uins.append(u)
                    try:
                        val = int(u)
                        alt: Optional[str] = None
                        if val >= 0x80000000:
                            alt = str(val - 0x100000000)
                        elif val < 0:
                            alt = str(val + 0x100000000)
                        if alt and alt not in seen:
                            seen.add(alt)
                            raw_uins.append(alt)
                    except ValueError:
                        pass
        except OSError:
            continue
    return raw_uins


def _wxid_candidates(wechat_base_dir: Path, wxid: Optional[str]) -> List[str]:
    candidates: List[str] = []
    seen: set[str] = set()

    def _add(val: Optional[str]) -> None:
        if not val:
            return
        cleaned = val.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for raw in (wechat_base_dir.name, wxid):
        if raw:
            m = _WXID_HASH_SUFFIX_RE.match(raw.strip())
            if m:
                _add(m.group(1))
    _add(wxid)
    _add(wechat_base_dir.name)
    return candidates


def derive_v2_image_keys(
    wechat_base_dir: Optional[Union[Path, str]],
    wxid: Optional[str] = None,
    *,
    samples: Optional[Sequence[bytes]] = None,
    uins: Optional[Sequence[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Derive and verify WeChat 4.1+ V2 DAT image AES/XOR keys offline.

    Returns ``None`` when no local V2 DAT sample can be verified; never logs or
    exposes account identifiers on failure.
    """
    if wechat_base_dir is None:
        return None
    base = Path(wechat_base_dir).expanduser()
    if not base.is_dir():
        return None

    v2_samples = list(samples) if samples is not None else collect_v2_dat_samples(base)
    if not v2_samples:
        return None

    cand_uins = list(uins) if uins is not None else discover_kvcomm_uins(base)
    if not cand_uins:
        return None

    wxid_list = _wxid_candidates(base, wxid)

    tried_keys: set[str] = set()
    for u in cand_uins:
        seeds: List[str] = []
        for w in wxid_list:
            seeds.append(f"{u}{w}")
        seeds.append(u)
        for w in wxid_list:
            seeds.append(f"{w}{u}")

        for seed in seeds:
            key_hex16 = hashlib.md5(seed.encode("utf-8")).hexdigest()[:16]
            if key_hex16 in tried_keys:
                continue
            tried_keys.add(key_hex16)

            verified = sum(1 for sample in v2_samples if verify_v2_image_aes_key(sample, key_hex16))
            if verified <= 0:
                continue

            xor_key: Optional[int] = None
            xor_key_source = "none"
            for sample in v2_samples:
                tail_xk = _extract_v2_tail_xor(sample, key_hex16)
                if tail_xk is not None:
                    xor_key = tail_xk
                    xor_key_source = "tail_detected"
                    break
            if xor_key is None:
                try:
                    xor_key = int(u) & 0xFF
                    xor_key_source = "uin_low_byte"
                except ValueError:
                    xor_key = None
                    xor_key_source = "none"

            return {
                "image_aes_key": key_hex16,
                "image_xor_key": xor_key,
                "xor_key_source": xor_key_source,
                "source": "kvcomm_md5",
                "verified_samples": verified,
            }

    return None
