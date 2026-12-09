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

"""Pure-Python ctypes Mach VM memory scanner for macOS WeChat (fallback for WeChat 4.0)."""
from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import re
import stat
import struct
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from wechat_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ, verify_page1_hmac
from wechat_mcp.crypto.lldb_keys import find_wechat_pid

logger = logging.getLogger("wechat_mcp.crypto.vm_scan")

VM_PROT_READ = 0x01
VM_PROT_WRITE = 0x02
VM_REGION_BASIC_INFO_64 = 9
CHUNK_SIZE = 2 * 1024 * 1024  # 2MB chunks
_OVERLAP_BYTES = 99
_CODEC_OVERLAP_BYTES = 128
_UINT64_MAX = (1 << 64) - 1
_MIN_USER_PTR = 0x10000
_MAX_USER_PTR = 0x0000FFFFFFFFFFFF
HEX_PATTERN = re.compile(rb"x'([0-9a-fA-F]{64})([0-9a-fA-F]{32})'")
# SQLCipher 4 / WCDB codec_ctx invariant header fields before key/cipher_ctx pointers:
# kdf_salt_sz=16, key_sz=32, iv_sz=16, hmac_salt_sz=16, page_sz=4096, keyspec_sz=99, reserve_sz=80, hmac_sz=64.
_CODEC_CTX_SIG = struct.pack("<8I", 16, 32, 16, 16, 4096, 99, 80, 64)


class _VMRegionSubmapInfo64(ctypes.Structure):
    """Darwin vm_region_submap_info_64 layout matching VM_REGION_SUBMAP_INFO_COUNT_64."""

    _pack_ = 4
    _fields_ = [
        ("protection", ctypes.c_int32),
        ("max_protection", ctypes.c_int32),
        ("inheritance", ctypes.c_uint32),
        ("offset", ctypes.c_uint64),
        ("user_tag", ctypes.c_uint32),
        ("pages_resident", ctypes.c_uint32),
        ("pages_shared_now_private", ctypes.c_uint32),
        ("pages_swapped_out", ctypes.c_uint32),
        ("pages_dirtied", ctypes.c_uint32),
        ("ref_count", ctypes.c_uint32),
        ("shadow_depth", ctypes.c_uint16),
        ("external_pager", ctypes.c_uint8),
        ("share_mode", ctypes.c_uint8),
        ("is_submap", ctypes.c_uint32),
        ("behavior", ctypes.c_int32),
        ("object_id", ctypes.c_uint32),
        ("user_wired_count", ctypes.c_uint16),
    ]


def _recover_codec_key_candidates(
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


class MachVMScanner:
    """Memory scanner using macOS Mach VM kernel APIs via ctypes."""

    def __init__(self, pid: int):
        if sys.platform != "darwin":
            raise OSError("MachVMScanner is only supported on macOS (darwin)")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("Invalid target PID for MachVMScanner")
        self.pid = pid
        self.task = 0
        self._libc = ctypes.CDLL(ctypes.util.find_library("c"))
        self._setup_bindings()
        self.task = self._get_task()

    def _setup_bindings(self) -> None:
        self._libc.mach_task_self.restype = ctypes.c_uint32

        self._libc.task_for_pid.argtypes = [
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._libc.task_for_pid.restype = ctypes.c_int

        self._libc.mach_port_deallocate.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        self._libc.mach_port_deallocate.restype = ctypes.c_int

        self._libc.mach_vm_region.argtypes = [
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._libc.mach_vm_region.restype = ctypes.c_int

        self._libc.mach_vm_read.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._libc.mach_vm_read.restype = ctypes.c_int

        self._libc.mach_vm_deallocate.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint64,
        ]
        self._libc.mach_vm_deallocate.restype = ctypes.c_int

        if hasattr(self._libc, "mach_vm_region_recurse"):
            self._libc.mach_vm_region_recurse.argtypes = [
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint64),
                ctypes.POINTER(ctypes.c_uint64),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            self._libc.mach_vm_region_recurse.restype = ctypes.c_int

    def _read_memory(self, address: int, length: int) -> Optional[bytes]:
        """Safely read *length* bytes from target task VM and deallocate the mapped buffer."""
        if not self.task or length <= 0:
            return None
        if address < _MIN_USER_PTR or address > _MAX_USER_PTR or length > _MAX_USER_PTR - address:
            return None
        data_ptr = ctypes.c_size_t(0)
        data_cnt = ctypes.c_uint32(0)
        kr = self._libc.mach_vm_read(
            self.task,
            address,
            length,
            ctypes.byref(data_ptr),
            ctypes.byref(data_cnt),
        )
        if kr != 0 or not data_ptr.value:
            return None
        try:
            if data_cnt.value <= 0:
                return b""
            return ctypes.string_at(data_ptr.value, min(length, data_cnt.value))
        finally:
            self._libc.mach_vm_deallocate(
                self._libc.mach_task_self(),
                data_ptr.value,
                data_cnt.value,
            )

    def _get_task(self) -> int:
        task = ctypes.c_uint32(0)
        self_task = self._libc.mach_task_self()
        kr = self._libc.task_for_pid(self_task, self.pid, ctypes.byref(task))
        if kr != 0:
            raise PermissionError(
                f"task_for_pid failed with kern_return_t={kr}. "
                "Ensure the process is run with root/sudo or appropriate debugging entitlements."
            )
        return task.value

    def close(self) -> None:
        """Deallocate the target Mach task port if held."""
        task = getattr(self, "task", 0)
        if task:
            self.task = 0
            try:
                self._libc.mach_port_deallocate(self._libc.mach_task_self(), task)
            except Exception:
                pass

    def __enter__(self) -> "MachVMScanner":
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def scan_for_raw_keys(self) -> List[Tuple[str, str]]:
        """Scan process writable memory regions for x'<64 hex key><32 hex salt>' patterns."""
        if not self.task:
            raise RuntimeError("MachVMScanner is closed")

        results: List[Tuple[str, str]] = []
        seen = set()

        address = ctypes.c_uint64(0)
        size = ctypes.c_uint64(0)
        info = (ctypes.c_int32 * 9)()
        info_cnt = ctypes.c_uint32(9)
        object_name = ctypes.c_uint32(0)

        data_ptr = ctypes.c_size_t(0)
        data_cnt = ctypes.c_uint32(0)

        while True:
            info_cnt.value = 9
            object_name.value = 0
            kr = self._libc.mach_vm_region(
                self.task,
                ctypes.byref(address),
                ctypes.byref(size),
                VM_REGION_BASIC_INFO_64,
                ctypes.byref(info),
                ctypes.byref(info_cnt),
                ctypes.byref(object_name),
            )
            if object_name.value:
                self._libc.mach_port_deallocate(self._libc.mach_task_self(), object_name.value)
                object_name.value = 0
            if kr != 0:
                break

            prot = info[0]
            region_addr = address.value
            region_size = size.value
            if region_size == 0 or region_addr > _UINT64_MAX - region_size:
                break

            # Filter for readable + writable memory regions
            if (prot & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE):
                curr = region_addr
                end = region_addr + region_size
                tail = b""

                while curr < end:
                    chunk_sz = min(CHUNK_SIZE, end - curr)
                    data_ptr.value = 0
                    data_cnt.value = 0
                    read_kr = self._libc.mach_vm_read(
                        self.task,
                        curr,
                        chunk_sz,
                        ctypes.byref(data_ptr),
                        ctypes.byref(data_cnt),
                    )
                    if read_kr == 0 and data_ptr.value:
                        try:
                            raw_buf = (
                                ctypes.string_at(data_ptr.value, data_cnt.value)
                                if data_cnt.value > 0
                                else b""
                            )
                        finally:
                            self._libc.mach_vm_deallocate(
                                self._libc.mach_task_self(),
                                data_ptr.value,
                                data_cnt.value,
                            )
                        if raw_buf:
                            search_buf = tail + raw_buf
                            for match in HEX_PATTERN.finditer(search_buf):
                                key_hex = match.group(1).decode("ascii").lower()
                                salt_hex = match.group(2).decode("ascii").lower()
                                pair = (key_hex, salt_hex)
                                if pair not in seen:
                                    seen.add(pair)
                                    results.append(pair)
                            tail = search_buf[-_OVERLAP_BYTES:]
                        else:
                            tail = b""
                    else:
                        tail = b""

                    curr += chunk_sz

            next_addr = region_addr + region_size
            if next_addr <= region_addr:
                break
            address.value = next_addr

        return results

    def scan_codec_contexts(
        self,
        target_salts: Optional[Iterable[bytes]] = None,
    ) -> List[Tuple[str, str]]:
        """Scan RW Mach VM submaps for SQLCipher codec_ctx structs and recover key/salt pairs."""
        if not self.task:
            raise RuntimeError("MachVMScanner is closed")
        if not hasattr(self._libc, "mach_vm_region_recurse"):
            return []

        salt_set: Optional[Set[bytes]] = set(target_salts) if target_salts is not None else None
        if salt_set is not None and not salt_set:
            return []

        results: List[Tuple[str, str]] = []
        seen_pairs: Set[Tuple[str, str]] = set()

        address = ctypes.c_uint64(0)
        size = ctypes.c_uint64(0)
        depth = ctypes.c_uint32(0)
        submap_info = _VMRegionSubmapInfo64()
        info_cnt_init = ctypes.sizeof(submap_info) // 4
        info_cnt = ctypes.c_uint32(info_cnt_init)

        while True:
            info_cnt.value = info_cnt_init
            kr = self._libc.mach_vm_region_recurse(
                self.task,
                ctypes.byref(address),
                ctypes.byref(size),
                ctypes.byref(depth),
                ctypes.byref(submap_info),
                ctypes.byref(info_cnt),
            )
            if kr != 0:
                break
            if submap_info.is_submap:
                depth.value += 1
                continue

            region_addr = address.value
            region_size = size.value
            if region_size == 0 or region_addr > _UINT64_MAX - region_size:
                break

            if (submap_info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (
                VM_PROT_READ | VM_PROT_WRITE
            ):
                curr = region_addr
                end = region_addr + region_size
                tail = b""

                while curr < end:
                    chunk_sz = min(CHUNK_SIZE, end - curr)
                    raw_buf = self._read_memory(curr, chunk_sz)
                    if raw_buf:
                        search_buf = tail + raw_buf
                        start = 0
                        while True:
                            pos = search_buf.find(_CODEC_CTX_SIG, start)
                            if pos < 0:
                                break
                            if pos + 112 <= len(search_buf):
                                salt_bytes: Optional[bytes] = None
                                for salt_off in (60, 56, 64):
                                    if pos + salt_off + 8 > len(search_buf):
                                        continue
                                    salt_ptr = struct.unpack_from("<Q", search_buf, pos + salt_off)[0]
                                    cand_salt = self._read_memory(salt_ptr, SALT_SZ)
                                    if (
                                        cand_salt
                                        and len(cand_salt) == SALT_SZ
                                        and (salt_set is None or cand_salt in salt_set)
                                    ):
                                        salt_bytes = cand_salt
                                        break
                                if salt_bytes is not None:
                                    salt_hex = salt_bytes.hex().lower()
                                    for ctx_off in (92, 100, 88, 96, 104, 108):
                                        if pos + ctx_off + 8 > len(search_buf):
                                            continue
                                        ctx_ptr = struct.unpack_from("<Q", search_buf, pos + ctx_off)[0]
                                        cipher_ctx = self._read_memory(ctx_ptr, 48)
                                        if not cipher_ctx or len(cipher_ctx) < 40:
                                            continue
                                        key_ptr = struct.unpack_from("<Q", cipher_ctx, 8)[0]
                                        ks_ptr = struct.unpack_from("<Q", cipher_ctx, 32)[0]
                                        raw_key = self._read_memory(key_ptr, KEY_SZ)
                                        if not raw_key or len(raw_key) != KEY_SZ:
                                            continue
                                        raw_keyspec = self._read_memory(ks_ptr, 99)
                                        for cand in _recover_codec_key_candidates(
                                            raw_key, raw_keyspec, salt_bytes
                                        ):
                                            pair = (cand.hex().lower(), salt_hex)
                                            if pair not in seen_pairs:
                                                seen_pairs.add(pair)
                                                results.append(pair)
                            start = pos + 1
                        tail = search_buf[-_CODEC_OVERLAP_BYTES:]
                    else:
                        tail = b""

                    curr += chunk_sz

            next_addr = region_addr + region_size
            if next_addr <= region_addr:
                break
            address.value = next_addr

        return results


def _read_page1_no_follow(abs_p: Path) -> Optional[bytes]:
    if abs_p.is_symlink():
        return None
    try:
        fd = os.open(
            abs_p,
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
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size < PAGE_SZ:
                return None
            page1 = fh.read(PAGE_SZ)
            return page1 if len(page1) == PAGE_SZ else None
    except OSError:
        return None


def scan_process_keys(
    pid: Optional[int] = None,
    db_dir: Optional[Path] = None,
) -> Dict[str, str]:
    """Scan WeChat process memory for SQLCipher keys and match against databases in db_dir."""
    if db_dir is None:
        raise ValueError("db_dir is required to verify extracted process keys")
    db_path = Path(db_dir)
    if db_path.is_symlink() or not db_path.is_dir():
        raise ValueError("db_dir must be an existing non-symlink directory")

    target_pid = pid if pid is not None else find_wechat_pid()
    if target_pid is None or isinstance(target_pid, bool) or target_pid <= 0:
        raise RuntimeError("WeChat process is not running.")

    scanner = MachVMScanner(target_pid)
    try:
        raw_keys = scanner.scan_for_raw_keys()

        # Read salt from page 1 of each DB
        db_salts: Dict[str, Tuple[bytes, bytes]] = {}  # rel_path -> (salt_bytes, page1)
        db_root = db_path.resolve()
        for root, dirs, files in os.walk(db_path, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
            for f in sorted(files):
                if not f.endswith(".db"):
                    continue
                if f.endswith(
                    ("-wal", "-shm", "-first.material", "-incremental.material", "-last.material", ".kvdb")
                ):
                    continue
                abs_p = Path(root) / f
                if abs_p.is_symlink():
                    continue
                try:
                    if not abs_p.resolve().is_relative_to(db_root):
                        continue
                    rel_p = abs_p.relative_to(db_path).as_posix()
                    page1 = _read_page1_no_follow(abs_p)
                    if page1 is not None:
                        db_salts[rel_p] = (page1[:SALT_SZ], page1)
                except OSError:
                    continue

        matched_keys: Dict[str, str] = {}

        def _match_pairs(pairs: Iterable[Tuple[str, str]]) -> None:
            for key_hex, salt_hex in pairs:
                try:
                    salt_bytes = bytes.fromhex(salt_hex)
                    key_bytes = bytes.fromhex(key_hex)
                except ValueError:
                    continue

                for rel_path, (db_salt, page1) in db_salts.items():
                    if rel_path in matched_keys:
                        continue
                    if db_salt == salt_bytes and verify_page1_hmac(page1, key_bytes):
                        matched_keys[rel_path] = key_hex
                        logger.info("Mach VM matched the key for %s", rel_path)

        if raw_keys:
            _match_pairs(raw_keys)

        remaining_salts = {
            db_salt
            for rel_path, (db_salt, _) in db_salts.items()
            if rel_path not in matched_keys
        }
        if remaining_salts:
            scan_codec = getattr(scanner, "scan_codec_contexts", None)
            codec_keys = scan_codec(remaining_salts) if callable(scan_codec) else []
            if isinstance(codec_keys, list) and codec_keys:
                _match_pairs(codec_keys)
    finally:
        close_fn = getattr(scanner, "close", None)
        if callable(close_fn):
            close_fn()

    return matched_keys
