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

"""Pure-Python/ctypes Windows WeChat 4.x process-memory SQLCipher key scanner.

Three candidate layouts are scanned and every candidate is verified against the
database Page 1 HMAC and salt before being accepted:
1. Legacy plaintext ``x'<64hex enc_key><32hex salt>'`` keyspecs (WeChat 4.0.x).
2. SQLCipher ``codec_ctx`` signatures with 99-byte (optionally XOR-masked) keyspecs.
3. WCDB Config.Cipher runtime config nodes and XOR-masked blobs.

Windows API bindings are initialized only when :class:`Win32ProcessReader` is
constructed on Windows. Importing this module on macOS/Linux does not touch the
Windows API or lldb.
"""
from __future__ import annotations

import csv
import ctypes
import logging
import os
import re
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Protocol, Set, Tuple

from chatvault_mcp.crypto.codec_ctx import CODEC_CTX_SIG, recover_codec_key_candidates
from chatvault_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ, SQLITE_HDR, verify_page1_hmac

logger = logging.getLogger("chatvault_mcp.crypto.windows_scan")

CHUNK_SIZE = 2 * 1024 * 1024
OVERLAP_BYTES = 128
MAX_REGION_SCAN_BYTES = 512 * 1024 * 1024
MIN_READ_SIZE = 4096
MAX_CONFIG_BLOB_BYTES = 1024
MAX_NEEDLE_ADDRESSES = 128

CONFIG_CIPHER_NAME = b"com." b"Tencent.WCDB.Config.Cipher"
# 32-byte repeating XOR mask observed on Windows WCDB Config.Cipher blobs.
# Node layout observed on Windows WeChat 4.1.11-4.1.15: the (string ptr, len)
# pair sits at node+0x10/node+0x18, node+0x28 is the config object pointer,
# config+0x88 is the blob descriptor, and blob data/len live at +0x08/+0x10.
# Offsets may drift in newer clients; every recovered candidate is HMAC-verified.
# Sources:
# https://github.com/TANGandXUE/wcdb-key-tool (wcdb_key_tool_windows.py)
# https://github.com/a148325128-max/wechat-4x-kit (vendor crypto_engine.py)
# https://github.com/fangtimmy/wechat4-db-decrypt (src/wxexport/win/keyscan.py)
CONFIG_CIPHER_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)

# codec_ctx pointer offsets (relative to the invariant header signature) matching
# vm_scan.py, covering the known 4.2 layout and shifted variants.
_CODEC_SALT_OFFSETS = (60, 56, 64)
_CODEC_CIPHER_OFFSETS = (92, 100, 88, 96, 104, 108)

_MIN_USER_PTR = 0x1000
_MAX_USER_PTR = 0x0000_8000_0000_0000
_MEM_COMMIT = 0x1000
_PAGE_NOACCESS = 0x01
_PAGE_GUARD = 0x100
_READABLE_PROTECTS = frozenset({0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80})
_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_VM_READ = 0x0010
_PROCESS_ACCESS = _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ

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

_LEGACY_KEYS_PATTERN = re.compile(rb"[xX]'([0-9a-fA-F]{64})([0-9a-fA-F]{32})'")
_CONFIG_LITERAL_PATTERN = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")


@dataclass(frozen=True)
class MemoryRegion:
    """A readable committed process-memory region."""

    base: int
    size: int


class WindowsProcessReader(Protocol):
    """Minimal injectable process-memory reader protocol for Windows key scans."""

    def list_regions(self) -> Iterable[MemoryRegion]:
        """Return readable committed regions to scan."""

    def read(self, address: int, size: int) -> Optional[bytes]:
        """Read up to *size* bytes at *address*, or return None if unreadable."""

    def close(self) -> None:
        """Release the underlying process handle."""


class _MemoryBasicInformation64(ctypes.Structure):
    """Windows MEMORY_BASIC_INFORMATION (64-bit layout, 48 bytes)."""

    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", ctypes.c_uint32),
        ("_pad1", ctypes.c_uint32),
        ("RegionSize", ctypes.c_uint64),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("_pad2", ctypes.c_uint32),
    ]


class Win32ProcessReader:
    """Read-only Weixin.exe memory reader backed by ctypes/kernel32 (64-bit Windows)."""

    def __init__(self, pid: int):
        if sys.platform != "win32":
            raise OSError("Win32ProcessReader is only supported on Windows (win32)")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("Invalid target PID for Win32ProcessReader")
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            raise RuntimeError("Windows key extraction requires 64-bit Python")
        self.pid = pid
        self._handle: Optional[int] = None
        self._kernel32 = self._bind_kernel32()
        self._handle = self._open_process(pid)

    @staticmethod
    def _bind_kernel32():
        import ctypes.wintypes as wt

        win_dll = getattr(ctypes, "WinDLL", None) or ctypes.CDLL
        kernel32 = win_dll("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
        kernel32.OpenProcess.restype = wt.HANDLE
        kernel32.CloseHandle.argtypes = (wt.HANDLE,)
        kernel32.CloseHandle.restype = wt.BOOL
        kernel32.VirtualQueryEx.argtypes = (
            wt.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
        )
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        kernel32.ReadProcessMemory.argtypes = (
            wt.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        )
        kernel32.ReadProcessMemory.restype = wt.BOOL
        return kernel32

    def _open_process(self, pid: int) -> int:
        handle = self._kernel32.OpenProcess(_PROCESS_ACCESS, 0, pid)
        if not handle:
            err = ctypes.get_last_error()
            raise PermissionError(
                f"OpenProcess failed for Weixin.exe (pid={pid}, Win32 error={err}). "
                "Run with sufficient privileges (for example, Administrator) if access is denied."
            )
        return int(handle)

    def list_regions(self) -> List[MemoryRegion]:
        if not self._handle:
            return []
        regions: List[MemoryRegion] = []
        address = 0
        mbi = _MemoryBasicInformation64()
        while address < _MAX_USER_PTR:
            queried = self._kernel32.VirtualQueryEx(
                self._handle,
                ctypes.c_void_p(address),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            if not queried:
                break
            base = int(mbi.BaseAddress)
            size = int(mbi.RegionSize)
            if size <= 0:
                break
            protect = int(mbi.Protect)
            if (
                int(mbi.State) == _MEM_COMMIT
                and not (protect & (_PAGE_NOACCESS | _PAGE_GUARD))
                and (protect & 0xFF) in _READABLE_PROTECTS
            ):
                regions.append(MemoryRegion(base, size))
            next_address = base + size
            if next_address <= address:
                break
            address = next_address
        return regions

    def read(self, address: int, size: int) -> Optional[bytes]:
        if not self._handle or size <= 0:
            return None
        if (
            address < _MIN_USER_PTR
            or address >= _MAX_USER_PTR
            or size > _MAX_USER_PTR - address
        ):
            return None
        try:
            buf = ctypes.create_string_buffer(size)
            read_count = ctypes.c_size_t(0)
            ok = self._kernel32.ReadProcessMemory(
                self._handle,
                ctypes.c_void_p(address),
                buf,
                size,
                ctypes.byref(read_count),
            )
            if not ok or read_count.value == 0:
                return None
            return buf.raw[: int(read_count.value)]
        except Exception:
            return None

    def close(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle:
            self._handle = None
            try:
                self._kernel32.CloseHandle(handle)
            except Exception:
                pass

    def __enter__(self) -> "Win32ProcessReader":
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()


def discover_weixin_pid() -> Optional[int]:
    """Return the largest-memory running Weixin.exe PID on Windows, or None."""
    if sys.platform != "win32":
        return None
    try:
        result = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    best_pid: Optional[int] = None
    best_mem = -1
    for row in csv.reader(result.stdout.splitlines()):
        if len(row) < 5 or row[0].strip().lower() != "weixin.exe":
            continue
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue
        digits = "".join(ch for ch in row[4] if ch.isdigit())
        memory_kb = int(digits) if digits else 0
        if pid > 0 and memory_kb > best_mem:
            best_pid = pid
            best_mem = memory_kb
    return best_pid


def _read_ini_text(path: Path) -> str:
    try:
        raw = path.read_bytes()[:8192]
    except OSError:
        return ""
    for encoding in ("utf-8-sig", "gbk", "utf-8"):
        try:
            return raw.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace").strip()


def _windows_data_roots(
    appdata: Optional[Path] = None,
    home: Optional[Path] = None,
) -> List[Path]:
    home_path = Path(home) if home is not None else Path.home()
    if appdata is not None:
        appdata_path: Optional[Path] = Path(appdata)
    else:
        env_appdata = os.environ.get("APPDATA")
        appdata_path = Path(env_appdata) if env_appdata else home_path / "AppData" / "Roaming"

    roots: List[Path] = []
    seen: Set[str] = set()

    def _add(candidate: Optional[Path]) -> None:
        if candidate is None:
            return
        cleaned = str(candidate).strip().strip('"').strip("'")
        if not cleaned or "\x00" in cleaned:
            return
        path = Path(cleaned).expanduser()
        key = os.path.normcase(os.path.abspath(str(path)))
        if key not in seen:
            seen.add(key)
            roots.append(path)

    config_dir = (
        appdata_path / "Tencent" / "xwechat" / "config"
        if appdata_path is not None
        else None
    )
    if config_dir is not None:
        try:
            ini_files = sorted(config_dir.glob("*.ini")) if config_dir.is_dir() else []
        except OSError:
            ini_files = []
        for ini in ini_files:
            value = _read_ini_text(ini)
            if value:
                _add(Path(value))
    _add(home_path / "Documents")
    return roots


def _db_storage_mtime(db_dir: Path) -> float:
    newest = 0.0
    for path in (
        db_dir / "session" / "session.db",
        db_dir / "message" / "message_0.db",
        db_dir / "contact" / "contact.db",
        db_dir,
    ):
        try:
            newest = max(newest, path.stat().st_mtime)
        except OSError:
            continue
    return newest


def discover_windows_db_storages(
    appdata: Optional[Path] = None,
    home: Optional[Path] = None,
) -> List[Path]:
    """Return discovered Windows xwechat_files/*/db_storage dirs, most recent first."""
    found: List[Path] = []
    seen: Set[str] = set()
    for root in _windows_data_roots(appdata=appdata, home=home):
        if root.name.lower() == "xwechat_files":
            bases = [root]
        else:
            bases = [root / "xwechat_files", root]
        for base in bases:
            try:
                if not base.is_dir():
                    continue
                entries = sorted(base.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_dir() or entry.name in {"all_users", "Backup", "temp", "crash"}:
                    continue
                db_dir = entry / "db_storage"
                try:
                    is_dir = db_dir.is_dir()
                except OSError:
                    continue
                if not is_dir:
                    continue
                key = os.path.normcase(os.path.abspath(str(db_dir)))
                if key in seen:
                    continue
                seen.add(key)
                found.append(db_dir)
    found.sort(key=_db_storage_mtime, reverse=True)
    return found


def discover_windows_db_storage(
    appdata: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Optional[Path]:
    """Return the most recently used Windows db_storage directory, or None."""
    storages = discover_windows_db_storages(appdata=appdata, home=home)
    return storages[0] if storages else None


def _read_page1_no_follow(abs_p: Path) -> Optional[bytes]:
    if abs_p.is_symlink():
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(abs_p, flags)
    except OSError:
        return None
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size < PAGE_SZ:
                return None
            page1 = fh.read(PAGE_SZ)
            return page1 if len(page1) == PAGE_SZ else None
    except OSError:
        return None


def _collect_db_pages(db_dir: Path) -> Dict[str, Tuple[bytes, bytes]]:
    pages: Dict[str, Tuple[bytes, bytes]] = {}
    root = Path(db_dir).expanduser()
    try:
        if root.is_symlink() or not root.is_dir():
            return pages
        root_resolved = root.resolve()
    except OSError:
        return pages
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if not (current / d).is_symlink()
        )
        for fname in sorted(filenames):
            if not fname.endswith(".db") or fname.endswith(_IGNORED_DB_SUFFIXES):
                continue
            abs_p = current / fname
            if abs_p.is_symlink():
                continue
            try:
                if not abs_p.resolve().is_relative_to(root_resolved):
                    continue
            except OSError:
                continue
            page1 = _read_page1_no_follow(abs_p)
            if page1 is None or page1.startswith(SQLITE_HDR):
                continue
            rel_p = abs_p.relative_to(root).as_posix()
            pages[rel_p] = (page1[:SALT_SZ], page1)
    return pages


def _coerce_region(region: object) -> Optional[Tuple[int, int]]:
    if isinstance(region, tuple) and len(region) >= 2:
        try:
            return int(region[0]), int(region[1])
        except (TypeError, ValueError):
            return None
    base = getattr(region, "base", None)
    if base is None:
        base = getattr(region, "base_address", None)
    size = getattr(region, "size", None)
    if size is None:
        size = getattr(region, "region_size", None)
    try:
        return int(base), int(size)
    except (TypeError, ValueError):
        return None


class _ScanContext:
    def __init__(self, page_by_rel: Dict[str, Tuple[bytes, bytes]], deadline: float):
        self.page_by_rel = page_by_rel
        self.deadline = deadline
        self.salt_to_rels: Dict[bytes, List[str]] = {}
        for rel, (salt, _page1) in page_by_rel.items():
            self.salt_to_rels.setdefault(salt, []).append(rel)
        self.matched_keys: Dict[str, str] = {}
        self.needle_addresses: Set[int] = set()
        self._seen_candidates: Set[Tuple[bytes, Optional[bytes]]] = set()
        self._seen_codec_ctxs: Set[int] = set()
        self._seen_config_blobs: Set[Tuple[int, int]] = set()

    def timed_out(self) -> bool:
        return time.monotonic() >= self.deadline

    def all_matched(self) -> bool:
        return len(self.matched_keys) >= len(self.page_by_rel)

    def remaining_salts(self) -> Set[bytes]:
        return {
            salt
            for salt, rels in self.salt_to_rels.items()
            if any(rel not in self.matched_keys for rel in rels)
        }

    def verify(self, key: bytes, salt_hint: Optional[bytes]) -> bool:
        if len(key) != KEY_SZ:
            return False
        identity = (key, salt_hint)
        if identity in self._seen_candidates:
            return False
        self._seen_candidates.add(identity)
        if salt_hint is not None:
            rels = self.salt_to_rels.get(salt_hint)
            if not rels:
                return False
            targets = [rel for rel in rels if rel not in self.matched_keys]
        else:
            targets = [
                rel for rel in sorted(self.page_by_rel) if rel not in self.matched_keys
            ]
        if not targets:
            return False
        key_hex = key.hex().lower()
        matched_any = False
        for rel in targets:
            if self.timed_out():
                break
            _salt, page1 = self.page_by_rel[rel]
            if verify_page1_hmac(page1, key):
                self.matched_keys[rel] = key_hex
                logger.info("Windows memory matched the key for %s", rel)
                matched_any = True
        return matched_any


def _is_user_ptr(value: Optional[int]) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and _MIN_USER_PTR <= value < _MAX_USER_PTR
    )


def _safe_read(reader: WindowsProcessReader, address: int, size: int) -> Optional[bytes]:
    if (
        size <= 0
        or isinstance(address, bool)
        or not isinstance(address, int)
        or address < 0
        or address >= _MAX_USER_PTR
        or size > _MAX_USER_PTR - address
    ):
        return None
    try:
        read_fn = getattr(reader, "read", None)
        if callable(read_fn):
            data = read_fn(address, size)
        else:
            data = reader.read_memory(address, size)  # type: ignore[attr-defined]
    except Exception:
        return None
    if not data:
        return None
    try:
        return bytes(data[:size])
    except (TypeError, ValueError):
        return None


def _read_u64(reader: WindowsProcessReader, address: int) -> Optional[int]:
    raw = _safe_read(reader, address, 8)
    if raw is None or len(raw) < 8:
        return None
    return struct.unpack_from("<Q", raw, 0)[0]


def _read_fragments(
    reader: WindowsProcessReader,
    address: int,
    size: int,
    ctx: _ScanContext,
) -> Iterator[Tuple[int, bytes]]:
    if size <= 0 or ctx.timed_out():
        return
    data = _safe_read(reader, address, size)
    if data:
        yield address, data
        if len(data) < size:
            yield from _read_fragments(
                reader, address + len(data), size - len(data), ctx
            )
        return
    if size <= MIN_READ_SIZE:
        return
    mid = (size // 2 // MIN_READ_SIZE) * MIN_READ_SIZE
    if mid <= 0 or mid >= size:
        mid = size // 2
    if mid <= 0:
        return
    yield from _read_fragments(reader, address, mid, ctx)
    yield from _read_fragments(reader, address + mid, size - mid, ctx)


def _iter_search_buffers(
    reader: WindowsProcessReader,
    regions: Iterable[object],
    ctx: _ScanContext,
) -> Iterator[Tuple[int, bytes]]:
    for raw_region in regions:
        if ctx.timed_out():
            return
        coerced = _coerce_region(raw_region)
        if coerced is None:
            continue
        base, size = coerced
        if base < 0 or size <= 0 or size > MAX_REGION_SCAN_BYTES:
            continue
        tail = b""
        prev_end = -1
        offset = 0
        while offset < size:
            if ctx.timed_out():
                return
            chunk_size = min(CHUNK_SIZE, size - offset)
            chunk_address = base + offset
            for frag_address, data in _read_fragments(
                reader, chunk_address, chunk_size, ctx
            ):
                if tail and frag_address == prev_end:
                    search_base = frag_address - len(tail)
                    search_buf = tail + data
                else:
                    search_base = frag_address
                    search_buf = data
                yield search_base, search_buf
                tail = data[-OVERLAP_BYTES:]
                prev_end = frag_address + len(data)
            offset += chunk_size


def _hex_run_candidate_starts(length: int) -> List[int]:
    starts = [0]
    if length > 96:
        starts.extend(range(0, length - 63, 32))
        starts.append(length - 64)
    return [start for start in dict.fromkeys(starts) if 0 <= start <= length - 64]


def _config_blob_candidates(decoded: bytes) -> List[Tuple[bytes, Optional[bytes]]]:
    candidates: List[Tuple[bytes, Optional[bytes]]] = []
    seen: Set[Tuple[bytes, Optional[bytes]]] = set()
    for match in _CONFIG_LITERAL_PATTERN.finditer(decoded):
        run = match.group(1).decode("ascii", errors="ignore").lower()
        for start in _hex_run_candidate_starts(len(run)):
            key_hex = run[start : start + 64]
            if len(key_hex) != 64:
                continue
            try:
                key = bytes.fromhex(key_hex)
            except ValueError:
                continue
            salt_hint = None
            if start + 96 <= len(run):
                try:
                    salt_hint = bytes.fromhex(run[start + 64 : start + 96])
                except ValueError:
                    salt_hint = None
            identity = (key, salt_hint)
            if identity in seen:
                continue
            seen.add(identity)
            candidates.append(identity)
    return candidates


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    if not mask:
        return data
    mask_len = len(mask)
    return bytes(value ^ mask[index % mask_len] for index, value in enumerate(data))


def _process_codec_ctx(
    reader: WindowsProcessReader,
    ctx_address: int,
    ctx: _ScanContext,
) -> None:
    if ctx_address in ctx._seen_codec_ctxs:
        return
    ctx._seen_codec_ctxs.add(ctx_address)
    remaining = ctx.remaining_salts()
    if not remaining:
        return
    salt_bytes: Optional[bytes] = None
    for offset in _CODEC_SALT_OFFSETS:
        salt_ptr = _read_u64(reader, ctx_address + offset)
        if not _is_user_ptr(salt_ptr):
            continue
        candidate_salt = _safe_read(reader, salt_ptr, SALT_SZ)  # type: ignore[arg-type]
        if (
            candidate_salt is not None
            and len(candidate_salt) == SALT_SZ
            and candidate_salt in remaining
        ):
            salt_bytes = candidate_salt
            break
    if salt_bytes is None:
        return
    for offset in _CODEC_CIPHER_OFFSETS:
        if ctx.timed_out():
            return
        cipher_ptr = _read_u64(reader, ctx_address + offset)
        if not _is_user_ptr(cipher_ptr):
            continue
        cipher_ctx = _safe_read(reader, cipher_ptr, 48)  # type: ignore[arg-type]
        if cipher_ctx is None or len(cipher_ctx) < 40:
            continue
        key_ptr = struct.unpack_from("<Q", cipher_ctx, 8)[0]
        keyspec_ptr = struct.unpack_from("<Q", cipher_ctx, 32)[0]
        raw_key = (
            _safe_read(reader, key_ptr, KEY_SZ) if _is_user_ptr(key_ptr) else None
        )
        raw_keyspec = (
            _safe_read(reader, keyspec_ptr, 99) if _is_user_ptr(keyspec_ptr) else None
        )
        if raw_keyspec is not None and len(raw_keyspec) < 99:
            raw_keyspec = None
        if (not raw_key or len(raw_key) != KEY_SZ) and not raw_keyspec:
            continue
        for candidate in recover_codec_key_candidates(
            raw_key or b"", raw_keyspec, salt_bytes
        ):
            ctx.verify(candidate, salt_bytes)
            if ctx.all_matched() or ctx.timed_out():
                return


def _scan_memory_first_pass(
    reader: WindowsProcessReader,
    regions: Iterable[object],
    ctx: _ScanContext,
) -> None:
    for search_base, search_buf in _iter_search_buffers(reader, regions, ctx):
        if ctx.timed_out():
            return
        for match in _LEGACY_KEYS_PATTERN.finditer(search_buf):
            try:
                key = bytes.fromhex(match.group(1).decode("ascii"))
                salt_hint = bytes.fromhex(match.group(2).decode("ascii"))
            except ValueError:
                continue
            ctx.verify(key, salt_hint)
            if ctx.all_matched() or ctx.timed_out():
                return

        start = 0
        while True:
            pos = search_buf.find(CONFIG_CIPHER_NAME, start)
            if pos < 0:
                break
            if len(ctx.needle_addresses) < MAX_NEEDLE_ADDRESSES:
                ctx.needle_addresses.add(search_base + pos)
            start = pos + 1

        start = 0
        while True:
            pos = search_buf.find(CODEC_CTX_SIG, start)
            if pos < 0:
                break
            _process_codec_ctx(reader, search_base + pos, ctx)
            if ctx.all_matched() or ctx.timed_out():
                return
            start = pos + 1


def _process_config_reference(
    reader: WindowsProcessReader,
    pair_address: int,
    ctx: _ScanContext,
) -> None:
    node = _safe_read(reader, pair_address - 0x10, 0x50)
    if node is None or len(node) < 0x30:
        return
    str_ptr = struct.unpack_from("<Q", node, 0x10)[0]
    str_len = struct.unpack_from("<Q", node, 0x18)[0]
    if str_ptr not in ctx.needle_addresses or str_len != len(CONFIG_CIPHER_NAME):
        return
    config_ptr = struct.unpack_from("<Q", node, 0x28)[0]
    if not _is_user_ptr(config_ptr):
        return
    blob_obj = _safe_read(reader, config_ptr + 0x88, 0x28)
    if blob_obj is None or len(blob_obj) < 0x18:
        return
    blob_ptr = struct.unpack_from("<Q", blob_obj, 0x08)[0]
    blob_len = struct.unpack_from("<Q", blob_obj, 0x10)[0]
    if (
        not _is_user_ptr(blob_ptr)
        or not (0 < blob_len <= MAX_CONFIG_BLOB_BYTES)
    ):
        return
    blob_id = (blob_ptr, int(blob_len))
    if blob_id in ctx._seen_config_blobs:
        return
    ctx._seen_config_blobs.add(blob_id)
    blob = _safe_read(reader, blob_ptr, int(blob_len))
    if blob is None or len(blob) != blob_len:
        return
    for mask in (CONFIG_CIPHER_XOR_MASK, b""):
        decoded = _xor_repeat(blob, mask)
        for key, salt_hint in _config_blob_candidates(decoded):
            ctx.verify(key, salt_hint)
            if ctx.all_matched() or ctx.timed_out():
                return


def _scan_config_cipher(
    reader: WindowsProcessReader,
    regions: Iterable[object],
    ctx: _ScanContext,
) -> None:
    patterns: List[bytes] = []
    seen_patterns: Set[bytes] = set()
    for address in sorted(ctx.needle_addresses):
        pattern = struct.pack("<QQ", address, len(CONFIG_CIPHER_NAME))
        if pattern not in seen_patterns:
            seen_patterns.add(pattern)
            patterns.append(pattern)
    if not patterns:
        return
    for search_base, search_buf in _iter_search_buffers(reader, regions, ctx):
        if ctx.timed_out():
            return
        for pattern in patterns:
            pos = search_buf.find(pattern)
            while pos >= 0:
                if ctx.timed_out():
                    return
                _process_config_reference(reader, search_base + pos, ctx)
                if ctx.all_matched():
                    return
                pos = search_buf.find(pattern, pos + 1)


def extract_windows_keys(
    db_dir: Path,
    pid: Optional[int] = None,
    timeout_seconds: int = 45,
    *,
    reader: Optional[WindowsProcessReader] = None,
) -> Dict[str, str]:
    """Extract and HMAC-verify Windows WeChat 4.x SQLCipher keys from process memory.

    Returns ``{relative_db_path: 64-hex enc_key}``. Pass ``reader`` to inject a
    fake process reader for non-Windows tests. Only readers created internally
    are closed.
    """
    page_by_rel = _collect_db_pages(Path(db_dir))
    if not page_by_rel:
        return {}
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    if time.monotonic() >= deadline:
        return {}
    ctx = _ScanContext(page_by_rel, deadline)
    owned_reader = False
    active_reader = reader
    try:
        if active_reader is None:
            if sys.platform != "win32":
                return {}
            target_pid = pid if pid is not None else discover_weixin_pid()
            if (
                target_pid is None
                or isinstance(target_pid, bool)
                or not isinstance(target_pid, int)
                or target_pid <= 0
            ):
                return {}
            active_reader = Win32ProcessReader(target_pid)
            owned_reader = True
        if ctx.timed_out():
            return {}
        try:
            list_fn = getattr(active_reader, "list_regions", None)
            if callable(list_fn):
                regions = list(list_fn())
            else:
                regions = list(getattr(active_reader, "regions", []) or [])
        except Exception:
            regions = []
        if not regions:
            return {}
        _scan_memory_first_pass(active_reader, regions, ctx)
        if (
            not ctx.all_matched()
            and not ctx.timed_out()
            and ctx.needle_addresses
        ):
            _scan_config_cipher(active_reader, regions, ctx)
    finally:
        if owned_reader and active_reader is not None:
            close_fn = getattr(active_reader, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
    return dict(sorted(ctx.matched_keys.items()))


__all__ = [
    "CONFIG_CIPHER_NAME",
    "CONFIG_CIPHER_XOR_MASK",
    "CHUNK_SIZE",
    "MAX_REGION_SCAN_BYTES",
    "MemoryRegion",
    "Win32ProcessReader",
    "WindowsProcessReader",
    "discover_weixin_pid",
    "discover_windows_db_storage",
    "discover_windows_db_storages",
    "extract_windows_keys",
]
