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

"""Pure-stdlib Linux /proc/<pid>/mem scanner for WeChat 4.x SQLCipher keys."""
from __future__ import annotations

import logging
import os
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from chatvault_mcp.crypto.codec_recovery import (
    CIPHER_CTX_KEYSPEC_PTR_OFFSET,
    CIPHER_CTX_KEY_PTR_OFFSET,
    CODEC_CTX_CIPHER_CTX_PTR_OFFSETS,
    CODEC_CTX_MIN_READ,
    CODEC_CTX_SALT_PTR_OFFSETS,
    CODEC_CTX_SIG,
    recover_codec_key_candidates,
)
from chatvault_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ, SQLITE_HDR, verify_page1_hmac
from chatvault_mcp.crypto.kdf import _read_page1_safe

logger = logging.getLogger("chatvault_mcp.crypto.linux_scan")

PROC_ROOT = Path("/proc")
CHUNK_SIZE = 4 * 1024 * 1024
# 512-byte tail keeps a full 99-byte x'<64hex><32hex>' keyspec and a 116-byte codec_ctx
# header/pointer window intact across chunk boundaries.
_OVERLAP_BYTES = 512
_MAX_SCAN_REGION_BYTES = 512 * 1024 * 1024
_MAX_MAPS_BYTES = 32 * 1024 * 1024
_MIN_USER_PTR = 0x10000
_MAX_USER_PTR = (1 << 63) - 1
_READ_FAILURE_STEP = 64 * 1024
_IGNORED_DB_SUFFIXES = (
    "-wal",
    "-shm",
    "-journal",
    "-first.material",
    "-incremental.material",
    "-last.material",
    ".kvdb",
    "-wal.db",
    "-shm.db",
    ".kvdb.db",
)
_SKIPPED_MAPPING_PATHS = {
    "[vvar]",
    "[vvar_vclock]",
    "[vdso]",
    "[vsyscall]",
    "[uprobes]",
}
_ADDR_RANGE_RE = re.compile(r"^[0-9a-fA-F]+-[0-9a-fA-F]+$")
_RSS_LINE_RE = re.compile(r"^Rss:\s+(\d+)\s+kB")
_PLAINTEXT_KEYSPEC_RE = re.compile(rb"x'([0-9a-fA-F]{64})([0-9a-fA-F]{32})'")
# Fixed 32-byte repeating XOR mask for WeChat 4.1.x WCDB Config.Cipher keyspec
# literals on Linux (Moect PR #51 wx4/key.py CONFIG_XOR_MASK + scripts/moect_memscan.c).
_MASKED_KEYSPEC_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
_HEX_BYTE_ORDERS = frozenset(b"0123456789abcdefABCDEF")

_MASKED_KEYSPEC_PAIRS: Dict[bytes, List[int]] = {}
for _align in range(32):
    _pair = bytes(
        (
            ord("x") ^ _MASKED_KEYSPEC_XOR_MASK[_align],
            ord("'") ^ _MASKED_KEYSPEC_XOR_MASK[(_align + 1) % 32],
        )
    )
    _MASKED_KEYSPEC_PAIRS.setdefault(_pair, []).append(_align)


@dataclass(frozen=True)
class _MapRegion:
    start: int
    end: int
    rss: Optional[int]


class LinuxProcReader:
    """Bounded reader for /proc/<pid>/smaps, maps, and mem."""

    def __init__(self, proc_root: Optional[Path] = None):
        self.proc_root = Path(proc_root) if proc_root is not None else PROC_ROOT
        self._mem_fds: Dict[int, int] = {}

    def _read_text_file(self, pid: int, name: str) -> Optional[str]:
        path = self.proc_root / str(pid) / name
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return None
        try:
            chunks: List[bytes] = []
            remaining = _MAX_MAPS_BYTES
            while remaining > 0:
                data = os.read(fd, min(1024 * 1024, remaining))
                if not data:
                    break
                chunks.append(data)
                remaining -= len(data)
            if not chunks:
                return ""
            return b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            return None
        finally:
            os.close(fd)

    def read_smaps(self, pid: int) -> Optional[str]:
        return self._read_text_file(pid, "smaps")

    def read_maps(self, pid: int) -> Optional[str]:
        return self._read_text_file(pid, "maps")

    def _mem_fd(self, pid: int) -> Optional[int]:
        fd = self._mem_fds.get(pid)
        if fd is not None:
            return fd
        try:
            fd = os.open(
                self.proc_root / str(pid) / "mem",
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
            )
        except OSError:
            return None
        self._mem_fds[pid] = fd
        return fd

    def read_mem(self, pid: int, address: int, length: int) -> bytes:
        if not _is_valid_ptr(address, length):
            return b""
        fd = self._mem_fd(pid)
        if fd is None:
            return b""
        chunks: List[bytes] = []
        pos = address
        remaining = length
        try:
            while remaining > 0:
                part = os.pread(fd, remaining, pos)
                if not part:
                    break
                chunks.append(part)
                pos += len(part)
                remaining -= len(part)
        except OSError:
            pass
        return b"".join(chunks)

    def close(self) -> None:
        for fd in self._mem_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self._mem_fds.clear()


def _is_valid_ptr(address: int, length: int) -> bool:
    if address < _MIN_USER_PTR or address > _MAX_USER_PTR or length <= 0:
        return False
    return length <= _MAX_USER_PTR - address + 1


def _read_proc_text(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return ""
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _proc_wechat_name(proc_dir: Path) -> bool:
    comm = _read_proc_text(proc_dir / "comm").strip().lower()
    if comm in ("wechat", "weixin"):
        return True
    cmdline = _read_proc_text(proc_dir / "cmdline")
    if not cmdline:
        return False
    argv0 = cmdline.split("\x00", 1)[0]
    if not argv0:
        return False
    base = os.path.basename(argv0).lower()
    return base in ("wechat", "weixin")


def _proc_rss_bytes(proc_dir: Path) -> int:
    status = _read_proc_text(proc_dir / "status")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) * 1024
                except ValueError:
                    return 0
    return 0


def discover_wechat_pid(proc_root: Optional[Path] = None) -> Optional[int]:
    """Find the running Linux WeChat main process PID, excluding the current process."""
    root = Path(proc_root) if proc_root is not None else PROC_ROOT
    self_pid = os.getpid()
    candidates: List[Tuple[int, int]] = []
    try:
        entries = os.listdir(root)
    except OSError:
        return None
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 0 or pid == self_pid:
            continue
        proc_dir = root / entry
        try:
            if proc_dir.is_symlink() or not proc_dir.is_dir():
                continue
        except OSError:
            continue
        if not _proc_wechat_name(proc_dir):
            continue
        rss = _proc_rss_bytes(proc_dir)
        candidates.append((rss, pid))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (-item[0], item[1]))
    return candidates[0][1]


def discover_linux_db_storage(home: Optional[Path] = None) -> Optional[Path]:
    """Locate a Linux WeChat db_storage directory from standard home candidates."""
    base = Path(home).expanduser() if home is not None else Path.home()
    roots: List[Path] = []

    def _add_root(path: Path) -> None:
        if path not in roots:
            roots.append(path)

    for name in ("文档", "Documents"):
        _add_root(base / name / "xwechat_files")
    _add_root(base / "xwechat_files")
    _add_root(base / ".local" / "share" / "weixin" / "data")
    _add_root(base / ".var" / "app" / "com.tencent.WeChat" / "xwechat_files")
    try:
        from chatvault_mcp.platform.paths import get_wechat_search_roots

        for root in get_wechat_search_roots(
            home=base,
            platform="linux",
            existing_only=False,
        ):
            _add_root(root)
    except Exception:
        pass

    candidates: List[Tuple[float, str, Path]] = []
    seen: Set[Path] = set()
    for root in roots:
        try:
            if root.is_symlink() or not root.is_dir():
                continue
        except OSError:
            continue
        account_dirs: List[Path] = [root]
        try:
            account_dirs.extend(sorted(root.iterdir(), key=lambda p: p.name))
        except OSError:
            pass
        for account_dir in account_dirs:
            try:
                if account_dir.is_symlink() or not account_dir.is_dir():
                    continue
            except OSError:
                continue
            db_dir = account_dir / "db_storage"
            try:
                if db_dir.is_symlink() or not db_dir.is_dir() or db_dir in seen:
                    continue
                mtime = db_dir.stat().st_mtime
            except OSError:
                continue
            seen.add(db_dir)
            candidates.append((mtime, str(db_dir), db_dir))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (-item[0], item[1]))
    return candidates[0][2]


def _parse_proc_maps_text(text: str, *, with_rss: bool) -> List[_MapRegion]:
    regions: List[_MapRegion] = []
    current: Optional[Tuple[int, int, bool, str]] = None
    current_rss = 0

    def _flush() -> None:
        nonlocal current
        if current is None:
            return
        start, end, writable, path = current
        current = None
        if not writable:
            return
        if with_rss and current_rss <= 0:
            return
        if end <= start or start <= 0 or end > _MAX_USER_PTR + 1:
            return
        if end - start > _MAX_SCAN_REGION_BYTES:
            return
        if path in _SKIPPED_MAPPING_PATHS or path.startswith("[vvar") or path.startswith("/dev/"):
            return
        regions.append(_MapRegion(start=start, end=end, rss=current_rss if with_rss else None))

    for raw_line in text.splitlines():
        if with_rss:
            match_rss = _RSS_LINE_RE.match(raw_line)
            if match_rss:
                current_rss = int(match_rss.group(1)) * 1024
                continue
        parts = raw_line.split()
        if len(parts) < 2 or not _ADDR_RANGE_RE.match(parts[0]):
            continue
        start_s, _, end_s = parts[0].partition("-")
        try:
            start = int(start_s, 16)
            end = int(end_s, 16)
        except ValueError:
            continue
        perms = parts[1]
        path = " ".join(parts[5:]) if len(parts) > 5 else ""
        _flush()
        current = (start, end, perms.startswith("rw"), path)
        current_rss = 0
    _flush()
    return regions


def _collect_db_pages(db_dir: Path) -> Dict[str, bytes]:
    pages: Dict[str, bytes] = {}
    try:
        db_root = db_dir.resolve()
    except OSError:
        return pages
    for root, dirs, files in os.walk(db_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        for filename in sorted(files):
            if not filename.endswith(".db") or filename.endswith(_IGNORED_DB_SUFFIXES):
                continue
            abs_p = Path(root) / filename
            if abs_p.is_symlink():
                continue
            try:
                if not abs_p.resolve().is_relative_to(db_root):
                    continue
                rel_p = abs_p.relative_to(db_dir).as_posix()
            except OSError:
                continue
            page1 = _read_page1_safe(abs_p)
            if page1 is None or len(page1) != PAGE_SZ or page1.startswith(SQLITE_HDR):
                continue
            pages[rel_p] = page1
    return pages


def _decode_masked_keyspec(buf: bytes, start: int, align: int) -> Optional[bytes]:
    decoded = bytearray()
    pos = start + 2
    limit = min(len(buf), start + 2 + 96 + 1)
    while pos < limit:
        byte = buf[pos] ^ _MASKED_KEYSPEC_XOR_MASK[(align + pos - start) % 32]
        if byte == 0x27:
            return bytes(decoded) if len(decoded) == 96 else None
        if byte not in _HEX_BYTE_ORDERS:
            return None
        decoded.append(byte)
        pos += 1
    return None


def _read_target_mem(reader: object, pid: int, address: int, length: int) -> bytes:
    if not _is_valid_ptr(address, length):
        return b""
    fn = getattr(reader, "read_mem", None)
    if not callable(fn):
        return b""
    try:
        data = fn(pid, address, length)
    except Exception:
        return b""
    if not isinstance(data, (bytes, bytearray)):
        return b""
    return bytes(data)


def extract_linux_keys(
    db_dir: Path,
    pid: Optional[int] = None,
    timeout_seconds: int = 45,
    *,
    proc_reader: Optional[object] = None,
) -> Dict[str, str]:
    """Scan Linux process memory for SQLCipher keys verified against db_dir page-1 HMACs."""
    db_path = Path(db_dir)
    if db_path.is_symlink() or not db_path.is_dir():
        raise ValueError("db_dir must be an existing non-symlink directory")

    db_entries = _collect_db_pages(db_path)
    if not db_entries:
        return {}
    reader = proc_reader if proc_reader is not None else LinuxProcReader()
    if pid is None:
        proc_root = getattr(reader, "proc_root", None) if proc_reader is not None else None
        pid = discover_wechat_pid(proc_root=proc_root if isinstance(proc_root, Path) else None)
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("WeChat process is not running.")

    salt_map: Dict[bytes, List[Tuple[str, bytes]]] = {}
    for rel_path, page1 in db_entries.items():
        salt_map.setdefault(page1[:SALT_SZ], []).append((rel_path, page1))

    matched_keys: Dict[str, str] = {}
    tried_candidates: Set[Tuple[bytes, bytes]] = set()
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))

    def _timed_out() -> bool:
        return time.monotonic() >= deadline

    def _unmatched_salts() -> Set[bytes]:
        return {
            salt
            for salt, entries in salt_map.items()
            if any(rel not in matched_keys for rel, _ in entries)
        }

    def _verify_candidate(key_bytes: bytes, salt_bytes: bytes) -> bool:
        if len(key_bytes) != KEY_SZ or len(salt_bytes) != SALT_SZ:
            return False
        targets = salt_map.get(salt_bytes)
        if not targets:
            return False
        candidate = (key_bytes, salt_bytes)
        if candidate in tried_candidates:
            return False
        tried_candidates.add(candidate)
        for rel_path, page1 in targets:
            if rel_path in matched_keys:
                continue
            if verify_page1_hmac(page1, key_bytes):
                matched_keys[rel_path] = key_bytes.hex().lower()
                logger.info("Linux memory scan matched the key for %s", rel_path)
        return len(matched_keys) >= len(db_entries)

    def _scan_codec_contexts(buf: bytes) -> bool:
        pos = buf.find(CODEC_CTX_SIG)
        while pos >= 0:
            if _timed_out():
                return False
            if pos + CODEC_CTX_MIN_READ <= len(buf):
                unmatched_salts = _unmatched_salts()
                if not unmatched_salts:
                    return True
                salt_bytes: Optional[bytes] = None
                for salt_off in CODEC_CTX_SALT_PTR_OFFSETS:
                    if pos + salt_off + 8 > len(buf):
                        continue
                    salt_ptr = struct.unpack_from("<Q", buf, pos + salt_off)[0]
                    if not _is_valid_ptr(salt_ptr, SALT_SZ):
                        continue
                    cand_salt = _read_target_mem(reader, pid, salt_ptr, SALT_SZ)
                    if len(cand_salt) == SALT_SZ and cand_salt in unmatched_salts:
                        salt_bytes = cand_salt
                        break
                if salt_bytes is not None:
                    for ctx_off in CODEC_CTX_CIPHER_CTX_PTR_OFFSETS:
                        if pos + ctx_off + 8 > len(buf):
                            continue
                        ctx_ptr = struct.unpack_from("<Q", buf, pos + ctx_off)[0]
                        if not _is_valid_ptr(ctx_ptr, 48):
                            continue
                        cipher_ctx = _read_target_mem(reader, pid, ctx_ptr, 48)
                        if len(cipher_ctx) < 40:
                            continue
                        key_ptr = struct.unpack_from(
                            "<Q", cipher_ctx, CIPHER_CTX_KEY_PTR_OFFSET
                        )[0]
                        ks_ptr = struct.unpack_from(
                            "<Q", cipher_ctx, CIPHER_CTX_KEYSPEC_PTR_OFFSET
                        )[0]
                        raw_key = _read_target_mem(reader, pid, key_ptr, KEY_SZ)
                        if len(raw_key) != KEY_SZ:
                            continue
                        raw_keyspec = _read_target_mem(reader, pid, ks_ptr, 99)
                        for cand in recover_codec_key_candidates(
                            raw_key,
                            raw_keyspec if len(raw_keyspec) >= 99 else None,
                            salt_bytes,
                        ):
                            if _verify_candidate(cand, salt_bytes):
                                return True
            pos = buf.find(CODEC_CTX_SIG, pos + 1)
        return False

    def _scan_buffer(buf: bytes) -> bool:
        for match in _PLAINTEXT_KEYSPEC_RE.finditer(buf):
            if _timed_out():
                return False
            try:
                key_bytes = bytes.fromhex(match.group(1).decode("ascii"))
                salt_bytes = bytes.fromhex(match.group(2).decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                continue
            if _verify_candidate(key_bytes, salt_bytes):
                return True

        for pair, alignments in _MASKED_KEYSPEC_PAIRS.items():
            pos = buf.find(pair)
            while pos >= 0:
                if _timed_out():
                    return False
                for align in alignments:
                    decoded = _decode_masked_keyspec(buf, pos, align)
                    if decoded is None:
                        continue
                    try:
                        key_bytes = bytes.fromhex(decoded[:64].decode("ascii"))
                        salt_bytes = bytes.fromhex(decoded[64:96].decode("ascii"))
                    except (UnicodeDecodeError, ValueError):
                        break
                    if _verify_candidate(key_bytes, salt_bytes):
                        return True
                    break
                pos = buf.find(pair, pos + 1)

        return _scan_codec_contexts(buf)

    read_smaps = getattr(reader, "read_smaps", None)
    smaps_text: Optional[str] = None
    if callable(read_smaps):
        try:
            smaps_text = read_smaps(pid)
        except Exception:
            smaps_text = None
    regions: List[_MapRegion] = []
    if smaps_text:
        regions = _parse_proc_maps_text(smaps_text, with_rss=True)
    if not regions:
        read_maps = getattr(reader, "read_maps", None)
        maps_text: Optional[str] = None
        if callable(read_maps):
            try:
                maps_text = read_maps(pid)
            except Exception:
                maps_text = None
        if maps_text:
            regions = _parse_proc_maps_text(maps_text, with_rss=False)

    if not regions:
        logger.warning(
            "No readable writable memory mappings for target process "
            "(process exited, permission denied, or Yama ptrace_scope restriction). "
            "For ptrace_scope=1 run with sudo or grant CAP_SYS_PTRACE to a read-only helper."
        )
        close_fn = getattr(reader, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
        return matched_keys

    any_memory_read = False
    try:
        done = False
        for region in regions:
            if done or _timed_out() or len(matched_keys) >= len(db_entries):
                break
            pos = region.start
            tail = b""
            while pos < region.end:
                if done or _timed_out() or len(matched_keys) >= len(db_entries):
                    done = True
                    break
                want = min(CHUNK_SIZE, region.end - pos)
                data = _read_target_mem(reader, pid, pos, want)
                if not data:
                    pos += _READ_FAILURE_STEP
                    tail = b""
                    continue
                any_memory_read = True
                combined = tail + data
                if _scan_buffer(combined):
                    done = True
                    break
                tail = combined[-_OVERLAP_BYTES:] if len(combined) > _OVERLAP_BYTES else combined
                pos += len(data)
    finally:
        close_fn = getattr(reader, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    if not any_memory_read and not matched_keys:
        logger.warning(
            "Target process memory could not be read (permission denied, process exited, "
            "or Yama ptrace_scope restriction). For ptrace_scope=1 run with sudo or grant "
            "CAP_SYS_PTRACE to a read-only helper."
        )
    return matched_keys


__all__ = [
    "CHUNK_SIZE",
    "LinuxProcReader",
    "discover_linux_db_storage",
    "discover_wechat_pid",
    "extract_linux_keys",
]
