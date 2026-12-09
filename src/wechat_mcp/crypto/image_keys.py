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
import itertools
import json
import os
from pathlib import Path
import re
import stat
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

_KVCOMM_STAT_UIN_RE = re.compile(
    r"^(?:key_)?(?:reportnow_)?(-?[0-9]{1,12})_.*\.(?:statistic|monitor)$"
)
_KVCOMM_MONITOR_UIN_RE = re.compile(r"^monitordata_(-?[0-9]{1,12})_[0-9]+$")
_KVCOMM_UIN_RE = _KVCOMM_STAT_UIN_RE  # Backwards-compatible alias for tests/diagnostics.
_ASCII_INT_RE = re.compile(r"^-?[0-9]{1,12}$")
_WXID_HASH_SUFFIX_RE = re.compile(r"^(.+)_[0-9a-fA-F]{4}$")
_MAX_SAMPLE_BYTES = 4 * 1024 * 1024
_UIN_MIN = -0x80000000
_UIN_MAX = 0xFFFFFFFF


def _in_uin_bounds(val: int) -> bool:
    return _UIN_MIN <= val <= _UIN_MAX


def _append_uin_with_signed_twin(raw_u: Any, out: List[str], seen: set[str]) -> None:
    """Validate an ASCII UIN, ignore logged-out UIN 0, and append signed/unsigned twin."""
    if raw_u is None or isinstance(raw_u, bool):
        return
    s = str(raw_u).strip()
    if not _ASCII_INT_RE.fullmatch(s):
        return
    try:
        val = int(s)
    except ValueError:
        return
    if val == 0 or not _in_uin_bounds(val):
        return
    norm = str(val)
    if norm not in seen:
        seen.add(norm)
        out.append(norm)
    alt: Optional[str] = None
    if val >= 0x80000000:
        alt = str(val - 0x100000000)
    elif val < 0:
        alt = str(val + 0x100000000)
    if alt and alt not in seen:
        seen.add(alt)
        out.append(alt)


def _sanitize_uins(uins: Sequence[Any], max_items: int = 128) -> List[str]:
    cleaned: List[str] = []
    seen: set[str] = set()
    for raw in uins:
        if len(cleaned) >= max_items:
            break
        if raw is None or isinstance(raw, bool):
            continue
        s = str(raw).strip()
        if not _ASCII_INT_RE.fullmatch(s):
            continue
        try:
            val = int(s)
        except ValueError:
            continue
        if not _in_uin_bounds(val):
            continue
        norm = str(val)
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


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
    if not dat_bytes or len(dat_bytes) < 15 or len(dat_bytes) > MAX_MEDIA_BYTES or not dat_bytes.startswith(V2_MAGIC):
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
    if max_samples <= 0 or max_scan <= 0 or max_dirs <= 0:
        return []
    base = Path(wechat_base_dir)
    if base.is_symlink() or not base.is_dir():
        return []

    msg_dir = base / "msg"
    attach_dir = msg_dir / "attach"
    if msg_dir.is_symlink() or attach_dir.is_symlink():
        return []

    if attach_dir.exists():
        if not attach_dir.is_dir():
            return []
        search_root = attach_dir
    else:
        search_root = base

    if search_root.is_symlink() or not search_root.is_dir():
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
                fd = os.open(
                    fp,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_BINARY", 0),
                )
            except OSError:
                continue
            try:
                fh = os.fdopen(fd, "rb")
            except Exception:
                os.close(fd)
                continue
            except BaseException:
                os.close(fd)
                raise
            try:
                with fh:
                    info = os.fstat(fh.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if info.st_size < 128 or info.st_size > _MAX_SAMPLE_BYTES:
                        continue
                    buf = fh.read(_MAX_SAMPLE_BYTES + 1)
                    if len(buf) < 128 or len(buf) > _MAX_SAMPLE_BYTES:
                        continue
                    if not buf.startswith(V2_MAGIC):
                        continue
                    samples.append(buf)
                if len(samples) >= max_samples:
                    return samples
            except OSError:
                continue
    return samples


def _discover_crashinfo_uins(
    docs_dir: Path,
    wxid_candidates: Sequence[str],
    *,
    max_dirs: int = 128,
    max_files: int = 64,
    max_bytes: int = 65536,
) -> List[str]:
    """Read bounded JSON context files under app_data/crashinfo/pending as UIN fallback."""
    if docs_dir.is_symlink() or not docs_dir.is_dir():
        return []
    cur_path = docs_dir
    for part in ("app_data", "crashinfo", "pending"):
        cur_path = cur_path / part
        if cur_path.is_symlink() or not cur_path.is_dir():
            return []

    wxid_set = {w.strip() for w in wxid_candidates if isinstance(w, str) and w.strip()}
    priority_uins: List[str] = []
    priority_seen: set[str] = set()
    other_uins: List[str] = []
    other_seen: set[str] = set()

    try:
        entries = sorted(cur_path.iterdir(), key=lambda p: p.name)
    except OSError:
        return []

    dirs_checked = 0
    files_read = 0
    for entry in entries:
        if dirs_checked >= max_dirs or files_read >= max_files:
            break
        if entry.is_symlink() or not entry.is_dir():
            continue
        dirs_checked += 1
        ctx = entry / "context.txt"
        if ctx.is_symlink():
            continue
        try:
            fd = os.open(
                ctx,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0),
            )
        except OSError:
            continue
        try:
            fh = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            continue
        try:
            with fh:
                info = os.fstat(fh.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > max_bytes:
                    continue
                raw = fh.read(max_bytes + 1)
                if not raw or len(raw) > max_bytes:
                    continue
            files_read += 1
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except (OSError, ValueError, UnicodeError):
            continue
        if not isinstance(payload, dict):
            continue
        raw_uin = payload.get("uin")
        raw_user = str(payload.get("username") or "").strip()
        m_suffix = _WXID_HASH_SUFFIX_RE.match(raw_user) if raw_user else None
        user_forms = {raw_user} if raw_user else set()
        if m_suffix:
            user_forms.add(m_suffix.group(1))
        if user_forms & wxid_set:
            _append_uin_with_signed_twin(raw_uin, priority_uins, priority_seen)
        else:
            _append_uin_with_signed_twin(raw_uin, other_uins, other_seen)

    merged: List[str] = []
    merged_seen: set[str] = set()
    for u in (*priority_uins, *other_uins):
        if u not in merged_seen:
            merged_seen.add(u)
            merged.append(u)
    return merged


def discover_kvcomm_uins(
    wechat_base_dir: Path,
    max_dirs: int = 200,
    max_files: int = 2000,
    *,
    wxid: Optional[str] = None,
) -> List[str]:
    """Collect candidate account uin integers from kvcomm stats and crashinfo context."""
    base = Path(wechat_base_dir)
    if base.is_symlink() or not base.is_dir():
        return []

    docs_dir: Optional[Path] = None
    search_roots: List[Path] = []
    if base.parent.name == "xwechat_files" and not base.parent.is_symlink():
        candidate_docs = base.parent.parent
        if not candidate_docs.is_symlink():
            docs_dir = candidate_docs
            for rel in (
                "app_data/net/kvcomm",
                "app_data/ilink/kvcomm",
                "app_data/kvcomm",
                "ilink/kvcomm",
            ):
                cand = candidate_docs / rel
                if not cand.is_symlink() and cand.is_dir():
                    search_roots.append(cand)
    for extra in (base / "kvcomm", base.parent / "all_users" / "kvcomm"):
        if not extra.is_symlink() and extra.is_dir() and extra not in search_roots:
            search_roots.append(extra)

    raw_uins: List[str] = []
    seen: set[str] = set()
    dirs_visited = 0
    files_visited = 0
    for root in search_roots:
        try:
            for dirpath, dirs, files in os.walk(root, followlinks=False):
                dirs_visited += 1
                if dirs_visited > max_dirs:
                    break
                dirs[:] = sorted(d for d in dirs if not (Path(dirpath) / d).is_symlink())
                for name in sorted(files):
                    files_visited += 1
                    if files_visited > max_files:
                        break
                    if (Path(dirpath) / name).is_symlink():
                        continue
                    m = _KVCOMM_STAT_UIN_RE.match(name) or _KVCOMM_MONITOR_UIN_RE.match(name)
                    if not m:
                        continue
                    _append_uin_with_signed_twin(m.group(1), raw_uins, seen)
                if files_visited > max_files:
                    break
        except OSError:
            continue
        if dirs_visited > max_dirs or files_visited > max_files:
            break

    if docs_dir is not None:
        for u in _discover_crashinfo_uins(docs_dir, _wxid_candidates(base, wxid)):
            if u not in seen:
                seen.add(u)
                raw_uins.append(u)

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
    if base.is_symlink() or not base.is_dir():
        return None

    v2_samples = list(itertools.islice(samples, 16)) if samples is not None else collect_v2_dat_samples(base)
    if not v2_samples:
        return None

    cand_uins = _sanitize_uins(uins) if uins is not None else discover_kvcomm_uins(base, wxid=wxid)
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
