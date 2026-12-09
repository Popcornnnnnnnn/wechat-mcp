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

"""Security, boundary, resource-leak, and crash-resilience hardening tests."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import http.client
import io
import json
import math
import os
from pathlib import Path
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import urllib.request
from unittest.mock import MagicMock, patch
import zlib

from Crypto.Cipher import AES
from fastapi.testclient import TestClient
try:
    import pilk
except ImportError:  # pragma: no cover - optional [media] extra
    pilk = None  # type: ignore[assignment]
import pytest

from tests.conftest import TEST_API_TOKEN, authenticated_api_client
from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from wechat_mcp import private_files
from wechat_mcp.api.server import create_api_app
from wechat_mcp.config import Config
from wechat_mcp.crypto import image_keys, lldb_keys, vm_scan
from wechat_mcp.crypto.decrypt import PAGE_SZ
from wechat_mcp.db import media_crypto, sns_crypto
from wechat_mcp.db.decompress import (
    MAX_CONTENT_BYTES,
    WCDB_CT_ZSTD,
    decompress_content,
    truncate_utf8_bytes,
)
from wechat_mcp.db.dossier import DossierBuilder
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.media import MediaManager
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.summary.pipeline import (
    DEFAULT_BASE_URL,
    MAX_LLM_RESPONSE_BYTES,
    SummaryPipeline,
    _SafeRedirectHandler as SummaryRedirectHandler,
)
from wechat_mcp.watcher.journal import EventJournal
from wechat_mcp.watcher.kqueue import VnodeFlags, VnodeWatch
from wechat_mcp.watcher.recall import RecallArchive

try:
    import zstandard
except ImportError:
    zstandard = None


# ---------------------------------------------------------------------------
# 1. private_files hardening
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sudo/pwd/geteuid only")
def test_invoking_user_owner_validation(monkeypatch):
    with patch("wechat_mcp.private_files.os.geteuid", return_value=0):
        for bad_uid in ("", "abc", "-1", "999999999999999999999999"):
            monkeypatch.setenv("SUDO_UID", bad_uid)
            monkeypatch.delenv("SUDO_GID", raising=False)
            assert private_files.invoking_user_owner() is None

        monkeypatch.setenv("SUDO_UID", "501")
        with patch("wechat_mcp.private_files.pwd.getpwuid", side_effect=KeyError("missing")):
            assert private_files.invoking_user_owner() is None

        monkeypatch.setenv("SUDO_GID", "-5")
        assert private_files.invoking_user_owner() is None

        monkeypatch.setenv("SUDO_GID", "bad_gid")
        assert private_files.invoking_user_owner() is None

        monkeypatch.setenv("SUDO_GID", "4294967296")
        assert private_files.invoking_user_owner() is None

        monkeypatch.setenv("SUDO_GID", "20")
        with patch("wechat_mcp.private_files.pwd.getpwuid") as lookup:
            lookup.return_value.pw_uid = 501
            lookup.return_value.pw_gid = 99
            assert private_files.invoking_user_owner() == (501, 20)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sudo/pwd/fchown only")
def test_sudo_open_private_input_and_lldb_merge_user_owned_keys(tmp_path: Path, monkeypatch):
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(json.dumps({"_image_aes_key": "0123456789abcdef"}), encoding="utf-8")
    os.chmod(keys_file, 0o644)

    db_dir = tmp_path / "db_storage"
    db_dir.mkdir()
    key_bytes = b"\x22" * 32
    generate_synthetic_encrypted_db(key_bytes, sql_script="CREATE TABLE t(x);", output_path=db_dir / "chat.db")

    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.setenv("SUDO_GID", "20")

    user_stat = os.stat_result((0o100644, 1, 1, 1, 501, 20, keys_file.stat().st_size, 0, 0, 0))
    other_stat = os.stat_result((0o100644, 1, 1, 1, 502, 20, keys_file.stat().st_size, 0, 0, 0))

    with (
        patch("wechat_mcp.private_files.os.geteuid", return_value=0),
        patch("wechat_mcp.private_files.pwd.getpwuid") as lookup,
        patch("wechat_mcp.private_files.os.fchown"),
        patch("wechat_mcp.private_files.os.chown"),
    ):
        lookup.return_value.pw_uid = 501
        lookup.return_value.pw_gid = 20

        with patch("wechat_mcp.private_files.os.fstat", return_value=user_stat):
            with private_files.open_private_input(keys_file, require_owner=True) as fh:
                assert json.load(fh)["_image_aes_key"] == "0123456789abcdef"

        with patch("wechat_mcp.private_files.os.fstat", return_value=other_stat):
            with pytest.raises(PermissionError):
                with private_files.open_private_input(keys_file, require_owner=True):
                    pass

        def fake_capture(_pid, _db_dir, _targets, staged_keys, _timeout):
            staged_keys.write_text(json.dumps({"chat.db": {"enc_key": key_bytes.hex()}}), encoding="utf-8")

        orig_fstat = os.fstat

        def fstat_for_501(fd: int):
            st = orig_fstat(fd)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 501, 20, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

        with (
            patch("wechat_mcp.crypto.lldb_keys._capture_lldb_keys", side_effect=fake_capture),
            patch("wechat_mcp.private_files.os.fstat", side_effect=fstat_for_501),
        ):
            extracted = lldb_keys.run_lldb_extraction(db_dir, keys_file, pid=1234)
        assert extracted == {"chat.db": key_bytes.hex()}
        merged = json.loads(keys_file.read_text(encoding="utf-8"))
        assert merged["_image_aes_key"] == "0123456789abcdef"
        assert merged["chat.db"]["enc_key"] == key_bytes.hex()


def test_private_files_rejects_symlinks_and_never_chmods_shared_dirs(tmp_path: Path, monkeypatch):
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)

    with pytest.raises(OSError):
        with private_files.private_output(sym_dir / "nested" / "secret.txt", "w") as out:
            out.write("nope")

    real_file = real_dir / "secret.txt"
    real_file.write_text("ok", encoding="utf-8")
    sym_file = tmp_path / "sym_file.txt"
    sym_file.symlink_to(real_file)

    with pytest.raises(OSError):
        with private_files.open_private_input(sym_file):
            pass

    # App-owned leaf directory tightened to 0o700
    leaf = tmp_path / "app_leaf"
    leaf.mkdir(mode=0o755)
    os.chmod(leaf, 0o755)
    with private_files.private_output(leaf / "item.txt", "w") as out:
        out.write("hello")
    if sys.platform != "win32":
        assert (leaf.stat().st_mode & 0o777) == 0o700

    # Never chmod shared dirs (mock Path.home() to a controlled shared dir)
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    os.chmod(fake_home, 0o755)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    with private_files.private_output(fake_home / "top_level_note.txt", "w") as out:
        out.write("note")
    if sys.platform != "win32":
        assert (fake_home.stat().st_mode & 0o777) == 0o755


def test_open_private_input_fd_leak_and_ownership_and_mode_mask(tmp_path: Path):
    target = tmp_path / "priv.txt"
    target.write_text("data", encoding="utf-8")
    os.chmod(target, 0o755)

    # Extra bits (exec/group/other) masked to 0o600
    with private_files.open_private_input(target, require_owner=True) as fh:
        assert fh.read() == "data"
    if sys.platform != "win32":
        assert (target.stat().st_mode & 0o7777) == 0o600

    # fd closed cleanly if os.fdopen raises
    closed_fds = []
    orig_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        orig_close(fd)

    with (
        patch("wechat_mcp.private_files.os.fdopen", side_effect=MemoryError("boom")),
        patch("wechat_mcp.private_files.os.close", side_effect=track_close),
    ):
        with pytest.raises(MemoryError):
            with private_files.open_private_input(target):
                pass
    assert len(closed_fds) == 1

    # restrict_existing_database enforces require_owner=True without leaking path
    if sys.platform != "win32":
        db_file = tmp_path / "db.sqlite"
        db_file.write_bytes(b"")
        fake_stat = MagicMock(st_mode=0o100600, st_uid=os.geteuid() + 1)
        with patch("wechat_mcp.private_files.os.fstat", return_value=fake_stat):
            with pytest.raises(PermissionError) as exc:
                private_files.restrict_existing_database(db_file)
        assert str(tmp_path) not in str(exc.value)

    # private_output rejects unsupported modes
    with pytest.raises(ValueError, match="Unsupported private output mode"):
        with private_files.private_output(tmp_path / "bad_mode.txt", "a"):
            pass


# ---------------------------------------------------------------------------
# 2. lldb_keys hardening
# ---------------------------------------------------------------------------


def test_lldb_keys_containment_and_metadata_preservation(tmp_path: Path):
    key_bytes = b"\x11" * 32
    db_dir = tmp_path / "db_storage"
    db_dir.mkdir()
    valid_db = db_dir / "chat.db"
    generate_synthetic_encrypted_db(key_bytes, sql_script="CREATE TABLE t(x);", output_path=valid_db)

    outside_db = tmp_path / "outside.db"
    generate_synthetic_encrypted_db(key_bytes, sql_script="CREATE TABLE t(x);", output_path=outside_db)
    sym_db = db_dir / "sym.db"
    sym_db.symlink_to(valid_db)

    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "_image_aes_key": "0123456789abcdef",
                "_image_xor_key": 77,
                "chat.db": {"enc_key": key_bytes.hex()},
                "../outside.db": {"enc_key": key_bytes.hex()},
                str(outside_db): {"enc_key": key_bytes.hex()},
                "sym.db": {"enc_key": key_bytes.hex()},
                "bad_entry.db": 12345,
            }
        ),
        encoding="utf-8",
    )

    verified = lldb_keys.verify_keys_file(keys_file, db_dir)
    assert "_image_aes_key" not in verified
    assert "_image_xor_key" not in verified
    assert verified["chat.db"] is True
    assert verified["../outside.db"] is False
    assert verified[str(outside_db)] is False
    assert verified["sym.db"] is False
    assert verified["bad_entry.db"] is False

    # collect_target_databases skips symlinks and short reads (< PAGE_SZ)
    (db_dir / "short.db").write_bytes(b"too short")
    targets = lldb_keys.collect_target_databases(db_dir)
    assert list(targets.keys()) == ["chat.db"]

    # run_lldb_extraction preserves _image_aes_key / _image_xor_key & existing DB keys
    existing_keys = tmp_path / "merged_keys.json"
    existing_keys.write_text(
        json.dumps(
            {
                "_image_aes_key": "0123456789abcdef",
                "_image_xor_key": 77,
                "old.db": {"enc_key": ("aa" * 32)},
            }
        ),
        encoding="utf-8",
    )

    def fake_capture(_pid, _db_dir, _targets, staged_keys, _timeout):
        staged_keys.write_text(
            json.dumps(
                {
                    "chat.db": {"enc_key": key_bytes.hex()},
                    "bad_hex.db": {"enc_key": "not_hex"},
                    "../escape.db": {"enc_key": key_bytes.hex()},
                }
            ),
            encoding="utf-8",
        )

    with patch("wechat_mcp.crypto.lldb_keys._capture_lldb_keys", side_effect=fake_capture):
        extracted = lldb_keys.run_lldb_extraction(db_dir, existing_keys, pid=1234)
    assert extracted == {"chat.db": key_bytes.hex()}
    merged = json.loads(existing_keys.read_text(encoding="utf-8"))
    assert merged["_image_aes_key"] == "0123456789abcdef"
    assert merged["_image_xor_key"] == 77
    assert merged["old.db"]["enc_key"] == "aa" * 32
    assert merged["chat.db"]["enc_key"] == key_bytes.hex()
    assert "bad_hex.db" not in merged
    assert "../escape.db" not in merged


def test_lldb_capture_script_work_dir_and_pgrep_flags(tmp_path: Path):
    staged = tmp_path / "work" / "keys.json"
    staged.parent.mkdir(mode=0o700)
    captured_cmds = []

    def fake_run(cmd, **kwargs):
        captured_cmds.append(cmd)
        # Verify LLDB python script was written inside work_dir, not TMPDIR
        scripts = list(staged.parent.glob("*.py"))
        assert len(scripts) == 1
        if sys.platform != "win32":
            assert (scripts[0].stat().st_mode & 0o777) == 0o600
        return MagicMock(returncode=0)

    with patch("wechat_mcp.crypto.lldb_keys.subprocess.run", side_effect=fake_run):
        lldb_keys._capture_lldb_keys(1234, tmp_path, {"chat.db": b"x" * PAGE_SZ}, staged, 10)

    assert len(captured_cmds) == 1
    assert "process detach" in captured_cmds[0]

    # find_wechat_pid passes -u <uid> and timeout=5 (POSIX pgrep only)
    if sys.platform != "win32":
        with patch("wechat_mcp.crypto.lldb_keys.subprocess.run") as run_mock:
            run_mock.return_value = MagicMock(returncode=0, stdout="4321\n")
            pid = lldb_keys.find_wechat_pid()
            assert pid == 4321
            args, kwargs = run_mock.call_args
            assert "-u" in args[0]
            assert kwargs["timeout"] == 5

    # grab_key_from_frame handles None / empty key_bytes cleanly
    frame = MagicMock()
    r_valid = MagicMock()
    r_valid.IsValid.return_value = True
    r_valid.GetValueAsUnsigned.side_effect = [0x1000, 32]
    frame.FindRegister.return_value = r_valid
    frame.GetThread.return_value.GetProcess.return_value.ReadMemory.return_value = None
    fake_lldb = MagicMock()
    fake_lldb.SBError.return_value.Success.return_value = True
    with patch.dict(sys.modules, {"lldb": fake_lldb}):
        assert lldb_keys.grab_key_from_frame(frame, {}) is False


# ---------------------------------------------------------------------------
# 3. image_keys hardening
# ---------------------------------------------------------------------------


def test_image_keys_symlinks_and_uin_bounds(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    base = tmp_path / "xwechat_files" / "wxid_test_user"
    attach = base / "msg" / "attach"
    kv = base / "kvcomm"
    attach.mkdir(parents=True)
    kv.mkdir(parents=True)

    # Plant symlinked .dat and non-ASCII/out-of-range UINs
    real_dat = outside / "real.dat"
    real_dat.write_bytes(media_crypto.V2_MAGIC + b"\x00" * 200)
    (attach / "sym.dat").symlink_to(real_dat)
    assert image_keys.collect_v2_dat_samples(base) == []

    # Arabic-Indic digits and out-of-range UINs rejected
    (kv / "key_١٢٣_0.statistic").write_bytes(b"\x00")
    (kv / "key_999999999999_0.statistic").write_bytes(b"\x00")
    (kv / "key_-2147483649_0.statistic").write_bytes(b"\x00")
    (kv / "key_4294967296_0.statistic").write_bytes(b"\x00")
    (kv / "key_123456_0.statistic").write_bytes(b"\x00")
    assert image_keys.discover_kvcomm_uins(base) == ["123456"]

    # _extract_v2_tail_xor enforces MAX_MEDIA_BYTES
    assert image_keys._extract_v2_tail_xor(media_crypto.V2_MAGIC + b"\x00" * 20, "0" * 16) is None
    with patch.object(image_keys, "MAX_MEDIA_BYTES", 32):
        assert image_keys._extract_v2_tail_xor(media_crypto.V2_MAGIC + b"\x00" * 40, "0" * 16) is None

    # Sanitized uins overrides filter invalid entries
    assert image_keys._sanitize_uins([None, True, "bad", "999999999999", "  12345 "]) == ["12345"]


# ---------------------------------------------------------------------------
# 4. vm_scan hardening
# ---------------------------------------------------------------------------


def test_vm_scan_resource_cleanup_and_page_aligned_overlap(tmp_path: Path):
    fake_libc = MagicMock()
    fake_libc.mach_task_self.return_value = 11

    def fake_task_for_pid(_self_task, _pid, task_ptr):
        ctypes.cast(task_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = 77
        return 0

    fake_libc.task_for_pid.side_effect = fake_task_for_pid

    # Build a synthetic key straddling a CHUNK_SIZE boundary across two mach_vm_read chunks
    secret_hex = "a" * 64
    salt_hex = "b" * 32
    pattern_bytes = f"x'{secret_hex}{salt_hex}'".encode("ascii")
    split_pos = 50
    chunk1 = b"\x00" * (vm_scan.CHUNK_SIZE - split_pos) + pattern_bytes[:split_pos]
    chunk2 = pattern_bytes[split_pos:] + b"\x00" * 128

    buf1 = ctypes.create_string_buffer(chunk1)
    buf2 = ctypes.create_string_buffer(chunk2)

    region_calls = []

    def fake_vm_region(_task, addr_p, size_p, _flavor, info_p, cnt_p, obj_p):
        addr = ctypes.cast(addr_p, ctypes.POINTER(ctypes.c_uint64))
        size = ctypes.cast(size_p, ctypes.POINTER(ctypes.c_uint64))
        info = ctypes.cast(info_p, ctypes.POINTER(ctypes.c_int32))
        cnt = ctypes.cast(cnt_p, ctypes.POINTER(ctypes.c_uint32))
        obj = ctypes.cast(obj_p, ctypes.POINTER(ctypes.c_uint32))
        region_calls.append(cnt[0])
        if addr[0] == 0:
            addr[0] = 0x100000
            size[0] = len(chunk1) + len(chunk2)
            info[0] = vm_scan.VM_PROT_READ | vm_scan.VM_PROT_WRITE
            obj[0] = 99
            return 0
        return 1

    read_addrs = []

    def fake_vm_read(_task, addr, _sz, data_ptr_p, data_cnt_p):
        read_addrs.append(addr)
        dp = ctypes.cast(data_ptr_p, ctypes.POINTER(ctypes.c_size_t))
        dc = ctypes.cast(data_cnt_p, ctypes.POINTER(ctypes.c_uint32))
        if addr == 0x100000:
            dp[0] = ctypes.addressof(buf1)
            dc[0] = len(chunk1)
            return 0
        if addr == 0x100000 + vm_scan.CHUNK_SIZE:
            dp[0] = ctypes.addressof(buf2)
            dc[0] = len(chunk2)
            return 0
        return 1

    fake_libc.mach_vm_region.side_effect = fake_vm_region
    fake_libc.mach_vm_read.side_effect = fake_vm_read
    fake_libc.mach_vm_deallocate.return_value = 0

    with (
        patch("wechat_mcp.crypto.vm_scan.sys.platform", "darwin"),
        patch("wechat_mcp.crypto.vm_scan.ctypes.CDLL", return_value=fake_libc),
    ):
        with vm_scan.MachVMScanner(1234) as scanner:
            found = scanner.scan_for_raw_keys()

    assert found == [(secret_hex, salt_hex)]
    # Reads happened on page-aligned chunk boundary (not -99)
    assert read_addrs == [0x100000, 0x100000 + vm_scan.CHUNK_SIZE]
    assert all(c == 9 for c in region_calls)
    # Deallocated object_name (99), both vm_read buffers, and task port (77)
    fake_libc.mach_port_deallocate.assert_any_call(11, 99)
    fake_libc.mach_port_deallocate.assert_any_call(11, 77)
    assert fake_libc.mach_vm_deallocate.call_count == 2

    # Non-darwin platform guard
    with patch("wechat_mcp.crypto.vm_scan.sys.platform", "linux"):
        with pytest.raises(OSError, match="darwin"):
            vm_scan.MachVMScanner(1234)

    # scan_process_keys requires valid non-symlink db_dir and honors pid=0 explicitly
    with pytest.raises(ValueError, match="db_dir"):
        vm_scan.scan_process_keys(1234, db_dir=None)
    with pytest.raises(RuntimeError):
        vm_scan.scan_process_keys(0, db_dir=tmp_path)


# ---------------------------------------------------------------------------
# 5. decompress.py hardening
# ---------------------------------------------------------------------------


def test_decompress_zlib_and_zstd_bombs_and_utf8_truncation():
    # 1. Zlib bomb bounded to cap + 1 without full allocation
    zlib_bomb = zlib.compress(b"Z" * (2 * 1024 * 1024))
    res_zlib = decompress_content(zlib_bomb, max_bytes=1024)
    assert res_zlib.endswith("... [TRUNCATED]")
    assert len(res_zlib.encode("utf-8")) <= 1024 + 32

    # Truncated zlib stream fails cleanly
    trunc_zlib = zlib.compress(b"hello world" * 20)[:-4]
    assert decompress_content(trunc_zlib) == "[Decompression Failed]"

    # 2. Zstd streaming frame (frame_content_size == -1) bomb & large streaming frame
    if zstandard:
        cctx = zstandard.ZstdCompressor()
        buf = io.BytesIO()
        with cctx.stream_writer(buf, closefd=False) as writer:
            writer.write(b"S" * (MAX_CONTENT_BYTES + 65536))
        streaming_payload = buf.getvalue()
        assert zstandard.frame_content_size(streaming_payload) == -1
        res_zstd = decompress_content(streaming_payload, wc_ct=WCDB_CT_ZSTD)
        assert res_zstd.endswith("... [TRUNCATED]")
        assert len(res_zstd) <= MAX_CONTENT_BYTES + 32

        # Multi-frame where frame 2 is truncated -> [Decompression Failed]
        multi_bad = cctx.compress(b"ok") + cctx.compress(b"bad" * 50)[:-4]
        assert decompress_content(multi_bad, wc_ct=WCDB_CT_ZSTD) == "[Decompression Failed]"

        # Multi-frame valid stream <= cap preserves all frames
        multi_ok = cctx.compress(b"hello ") + cctx.compress(b"world!")
        assert decompress_content(multi_ok, wc_ct=WCDB_CT_ZSTD, max_bytes=128) == "hello world!"

        # Multi-frame bomb: [small frame] + [large bomb frame] capped cleanly without OOM
        bomb_buf = io.BytesIO()
        with cctx.stream_writer(bomb_buf, closefd=False) as bwriter:
            bwriter.write(b"B" * (512 * 1024))
        multi_bomb = cctx.compress(b"head ") + bomb_buf.getvalue()
        res_bomb = decompress_content(multi_bomb, wc_ct=WCDB_CT_ZSTD, max_bytes=64)
        assert res_bomb.startswith("head BBB")
        assert res_bomb.endswith("... [TRUNCATED]")
        assert len(res_bomb.encode("utf-8")) <= 64 + 16

    # 3. UTF-8 byte truncation never splits multi-byte codepoints or exceeds max_bytes
    cjk = "你" * 50  # 150 UTF-8 bytes
    trunc = truncate_utf8_bytes(cjk, 10)
    assert len(trunc.encode("utf-8")) <= 10
    assert trunc == "你你你"  # 9 bytes
    res_str = decompress_content(cjk, max_bytes=10)
    assert res_str == "你你你... [TRUNCATED]"

    # Pre-sliced incomplete UTF-8 tail does not expand past cap via errors="replace"
    presliced = b"a\xe4\xbd"
    trunc_pre = truncate_utf8_bytes(presliced, 3)
    assert trunc_pre == "a"
    assert len(trunc_pre.encode("utf-8")) <= 3
    binary_tail = b"\xff\xff\xff\xff"
    assert len(truncate_utf8_bytes(binary_tail, 4).encode("utf-8")) <= 4


# ---------------------------------------------------------------------------
# 6. moments.py & sns_crypto.py hardening
# ---------------------------------------------------------------------------


def test_moments_ssrf_redirect_gzip_and_malformed_rows(tmp_path: Path, monkeypatch):
    # SSRF targets rejected before any network call
    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/a",
        "https://user:pass@example.com/a",
        "http://127.0.0.1/a",
        "https://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/a",
        "http://224.0.0.1/a",
        "http://[::1]/a",
        "http://[::ffff:127.0.0.1]/a",
        "http://localhost/a",
    ):
        with pytest.raises(ValueError):
            MomentsReader._fetch(bad_url)

    # DNS resolution returning private IP is rejected
    with patch(
        "wechat_mcp.db.moments.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    ):
        with pytest.raises(ValueError, match="Blocked non-global"):
            MomentsReader._fetch("https://rebind.example.com/img")

    # Cross-host redirect strips token & relative redirect to private IP is blocked
    seen_targets = []

    class FakeResponse:
        def __init__(self, body: bytes):
            self._body = body

        def read(self, n: int = -1) -> bytes:
            return self._body[:n] if n >= 0 else self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def __init__(self, handler):
            self.handler = handler

        def open(self, req, timeout=30):
            seen_targets.append(req.full_url)
            if "cdn1.example.com" in req.full_url:
                redir = self.handler.redirect_request(
                    req,
                    None,
                    302,
                    "Found",
                    http.client.HTTPMessage(),
                    "https://cdn2.example.com/asset?token=leakme&keep=1",
                )
                seen_targets.append(redir.full_url)
            return FakeResponse(b"ok-bytes")

    monkeypatch.setattr(urllib.request, "build_opener", lambda h: FakeOpener(h))
    with patch(
        "wechat_mcp.db.moments.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        data = MomentsReader._fetch("https://cdn1.example.com/pic#frag", token="secret_tok")
    assert data == b"ok-bytes"
    assert any("token=secret_tok&idx=1#frag" in u for u in seen_targets)
    assert any("token=leakme" not in u and "keep=1" in u for u in seen_targets)

    # Relative/protocol-relative redirect to private IP is blocked
    class RelRedirectOpener:
        def __init__(self, handler):
            self.handler = handler

        def open(self, req, timeout=30):
            return self.handler.redirect_request(
                req, None, 302, "Found", http.client.HTTPMessage(), "//127.0.0.1/internal"
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda h: RelRedirectOpener(h))
    with patch(
        "wechat_mcp.db.moments.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        with pytest.raises(ValueError, match="Blocked non-global"):
            MomentsReader._fetch("https://cdn1.example.com/pic")

    # Gzip bomb bounded at MAX_MOMENTS_BYTES
    import wechat_mcp.db.moments as moments_mod

    gz_bomb = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
    gz_payload = gz_bomb.compress(b"A" * 4096) + gz_bomb.flush()

    class BombOpener:
        def open(self, req, timeout=30):
            return FakeResponse(gz_payload)

    monkeypatch.setattr(urllib.request, "build_opener", lambda h: BombOpener())
    monkeypatch.setattr(moments_mod, "MAX_MOMENTS_BYTES", 512)
    with patch(
        "wechat_mcp.db.moments.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        with pytest.raises(ValueError, match="maximum size limit"):
            MomentsReader._fetch("https://cdn.example.com/bomb")

    # Symlinked sns.db, bytes user_name, overflow createTime, invalid sns_crypto key
    sns_dir = tmp_path / "sns"
    sns_dir.mkdir()
    real_db = tmp_path / "real_sns.db"
    with contextlib.closing(sqlite3.connect(real_db)) as db:
        db.execute("CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY, user_name BLOB, content TEXT)")
        xml_bad_ts = (
            "<SnsDataItem><TimelineObject>"
            "<id>1</id><createTime>99999999999999999</createTime><contentDesc>overflow</contentDesc>"
            "<ContentObject><mediaList><media><id>m1</id><type>2</type>"
            "<url key=\"not-an-int\">https://cdn.example.com/pic</url>"
            "</media></mediaList></ContentObject>"
            "</TimelineObject></SnsDataItem>"
        )
        db.execute("INSERT INTO SnsTimeLine VALUES (1, ?, ?)", (b"wxid_alice", xml_bad_ts))
        db.commit()

    sym_db = sns_dir / "sns.db"
    sym_db.symlink_to(real_db)
    assert MomentsReader(tmp_path).posts()["total"] == 0

    sym_db.unlink()
    real_db.rename(sym_db)
    reader = MomentsReader(tmp_path)
    posts = reader.posts()["posts"]
    assert len(posts) == 1
    assert posts[0]["user_name"] == "wxid_alice"
    assert posts[0]["time"] == ""

    # export_image handles bad sns_crypto key gracefully -> status='encrypted'
    monkeypatch.setattr(MomentsReader, "_fetch", staticmethod(lambda url, token=None, timeout=30: b"\x00" * 64))
    exp = reader.export_image(1, output_dir=tmp_path / "out")
    assert exp["status"] == "encrypted"

    with pytest.raises(ValueError, match="Invalid ISAAC-64 seed key"):
        sns_crypto.decrypt(b"abc", "not-an-int")
    with pytest.raises(ValueError, match="Invalid ISAAC-64 seed key"):
        sns_crypto.decrypt(b"abc", None)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 7. media.py & media_crypto.py hardening
# ---------------------------------------------------------------------------


def test_media_traversal_symlinks_and_media_crypto_bounds(tmp_path: Path, monkeypatch):
    base_dir = tmp_path / "wxid_test_media"
    db_dir = base_dir / "db_storage"
    hl_dir = db_dir / "hardlink"
    msg_dir = db_dir / "message"
    (base_dir / "msg" / "attach" / "d1" / "d2" / "Img").mkdir(parents=True)
    hl_dir.mkdir(parents=True)
    msg_dir.mkdir(parents=True)

    outside_file = tmp_path / "secret_host_file"
    outside_file.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    sym_dat = base_dir / "msg" / "attach" / "d1" / "d2" / "Img" / "abcd.dat"
    sym_dat.symlink_to(outside_file)

    with sqlite3.connect(hl_dir / "hardlink.db") as hdb:
        hdb.execute("CREATE TABLE dir2id(username TEXT PRIMARY KEY);")
        hdb.execute("INSERT INTO dir2id(rowid, username) VALUES (1, 'd1'), (2, 'd2');")
        hdb.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        hdb.execute("INSERT INTO image_hardlink_info_v4 VALUES ('1111111111111111', '../../../../../secret_host_file', 100, 1, 2, 2);")
        hdb.execute("INSERT INTO image_hardlink_info_v4 VALUES ('2222222222222222', '/etc/passwd', 100, 1, 2, 2);")
        hdb.execute("INSERT INTO image_hardlink_info_v4 VALUES ('3333333333333333', 'abcd.dat', 100, 1, 2, 2);")
        hdb.commit()

    mgr = MediaManager(HistoryReader(db_dir), wechat_base_dir=base_dir)
    cands = mgr._query_hardlink_candidates(
        "image",
        ["1111111111111111", "2222222222222222", "3333333333333333"],
        "wxid_alice",
        999999999999999999,  # overflow create_time handled safely
    )
    assert all(not c["exists_locally"] and c["_path"] is None for c in cands)

    # media_crypto sample rate, UnicodeEncodeError, MAX_PCM_BYTES, and _xor_bytes
    with pytest.raises(media_crypto.MediaDecodeError):
        media_crypto.parse_aes_key("你好世界" * 4)  # 16 non-latin-1 chars

    assert media_crypto._xor_bytes(b"\x12\x34\x56", 0xAB) == bytes(b ^ 0xAB for b in b"\x12\x34\x56")

    if pilk is not None:
        with tempfile.TemporaryDirectory() as td:
            pcm = Path(td) / "v.pcm"
            silk = Path(td) / "v.silk"
            samples = [int(5000 * math.sin(2 * math.pi * 440 * i / 16000)) for i in range(1600)]
            pcm.write_bytes(struct.pack("<" + "h" * len(samples), *samples))
            pilk.encode(str(pcm), str(silk), pcm_rate=16000, tencent=True)
            silk_bytes = silk.read_bytes()

        for bad_rate in (0, -1, 7999, 192001, True):
            with pytest.raises(ValueError):
                media_crypto.decode_silk_to_wav(silk_bytes, tmp_path / "x.wav", sample_rate=bad_rate)  # type: ignore[arg-type]

        monkeypatch.setattr(media_crypto, "MAX_PCM_BYTES", 100)
        with pytest.raises(media_crypto.MediaDecodeError, match="maximum allowed size"):
            media_crypto.decode_silk_to_wav(silk_bytes, tmp_path / "too_big.wav", sample_rate=16000)


# ---------------------------------------------------------------------------
# 8. summary/pipeline.py hardening
# ---------------------------------------------------------------------------


def test_summary_pipeline_ssrf_redirects_cap_and_citations(monkeypatch):
    # Empty env fallback
    monkeypatch.setenv("WECHAT_SUMMARY_BASE_URL", "")
    monkeypatch.setenv("WECHAT_SUMMARY_MODEL", "")
    p = SummaryPipeline(mock=True)
    assert p.base_url == DEFAULT_BASE_URL

    # Disallowed schemes, non-loopback HTTP, userinfo, non-global HTTPS literal IP
    for bad_base in (
        "http://remote.example.com/v1",
        "file:///etc/passwd",
        "ftp://example.com/v1",
        "https://user:pass@api.openai.com/v1",
        "https://169.254.169.254/v1",
        "https://127.0.0.1/v1",
    ):
        with pytest.raises(ValueError):
            SummaryPipeline(api_key="sk-test", base_url=bad_base)

    # Loopback HTTP is allowed
    local_p = SummaryPipeline(api_key="sk-test", base_url="http://127.0.0.1:11434/v1")
    assert local_p.base_url == "http://127.0.0.1:11434/v1"

    # Redirect handler strips Authorization and blocks non-global redirect IP
    handler = SummaryRedirectHandler()
    req = urllib.request.Request(
        "https://api.example.com/v1/chat/completions",
        headers={"Authorization": "Bearer secret_key", "Content-Type": "application/json"},
    )
    with pytest.raises(ValueError, match="Blocked non-global"):
        handler.redirect_request(
            req, None, 302, "Found", http.client.HTTPMessage(), "http://169.254.169.254/meta"
        )

    with patch(
        "wechat_mcp.summary.pipeline.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        new_req = handler.redirect_request(
            req, None, 302, "Found", http.client.HTTPMessage(), "https://other.example.com/v1/chat"
        )
    assert new_req is not None
    assert all(k.lower() != "authorization" for k in new_req.headers)
    assert all(k.lower() != "authorization" for k in new_req.unredirected_hdrs)

    # Response size capped at 2 MiB + 1
    class HugeResp:
        def read(self, n: int = -1) -> bytes:
            return b"{" + b"a" * (MAX_LLM_RESPONSE_BYTES + 1)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=30: HugeResp())
    with pytest.raises(ValueError, match="maximum allowed size"):
        local_p._call_llm("sys", "user")

    # Citation edge cases (None URL, non-dict)
    u = p.run_stage_understand("Sample text")
    chk = p.run_stage_check(
        u,
        citations=[
            {"claim": "Null url", "url": None, "source_opened": True},
            "not-a-dict",  # type: ignore[list-item]
            {"claim": "Valid", "url": "https://example.com/ok", "source_opened": True},
        ],
    )
    assert len(chk.citations) == 1
    assert len(chk.rejected_claims) == 2


# ---------------------------------------------------------------------------
# 9. favorites.py & dossier.py hardening
# ---------------------------------------------------------------------------


def test_favorites_and_dossier_bytes_recursion_symlinks_and_malformed(tmp_path: Path):
    fav_dir = tmp_path / "favorite"
    fav_dir.mkdir()
    real_fav = tmp_path / "real_fav.db"
    deep_xml = ("<a>" * 2000) + "deep" + ("</a>" * 2000)
    group_xml = b"wxid_alice:\n<favitem><title>Group Fav</title><fromusr>wxid_alice</fromusr></favitem>"

    with contextlib.closing(sqlite3.connect(real_fav)) as db:
        db.execute(
            "CREATE TABLE fav_db_item(local_id INT, server_id INT, type INT, update_time INT, content BLOB, source_id TEXT, fromusr BLOB, realchatname TEXT, star INT);"
        )
        db.execute("INSERT INTO fav_db_item VALUES (1, 10, 5, 1700000000, ?, 's1', ?, '', 0);", (group_xml, b"wxid_alice"))
        db.execute("INSERT INTO fav_db_item VALUES (2, 11, 5, 1700000001, ?, 's2', '', '', 0);", (deep_xml.encode("utf-8"),))
        db.commit()

    sym_fav = fav_dir / "favorite.db"
    sym_fav.symlink_to(real_fav)
    assert FavoritesReader(tmp_path).available() is False

    sym_fav.unlink()
    real_fav.rename(sym_fav)
    fav_reader = FavoritesReader(tmp_path)
    items = fav_reader.list_favorites()["favorites"]
    assert len(items) == 2
    by_id = {i["local_id"]: i for i in items}
    assert by_id[1]["title"] == "Group Fav"

    with patch("wechat_mcp.db.favorites.ET.fromstring", side_effect=RecursionError("deep xml")):
        rec_items = fav_reader.list_favorites()["favorites"]
    assert all(i["parse_error"] is True for i in rec_items)

    # Dossier handles bytes XML with group prefix, missing local_id, and malformed rows
    fake_reader = MagicMock()
    fake_reader.contact_db = None
    fake_reader.list_contacts.return_value = [{"username": "wxid_alice", "display_name": "Alice"}]
    fake_reader.list_chats.return_value = []
    fake_reader.get_messages.return_value = {
        "total": 2,
        "messages": [
            {"type": 49, "create_time": 100, "content": b"wxid_alice:\n<msg><appmsg><title>spec.pdf</title></appmsg></msg>"},
            "malformed_row",
        ],
    }
    fake_reader.iter_media_messages.side_effect = RuntimeError("force fallback")

    fake_favs = MagicMock()
    fake_favs.available.return_value = True
    fake_favs.list_favorites.return_value = {
        "favorites": [{"from_user": "wxid_alice", "title": "No Local ID"}]  # missing local_id
    }

    dossier = DossierBuilder(fake_reader, favorites_reader=fake_favs).build("wxid_alice", days=0)
    assert dossier["found"] is True
    assert dossier["shared_media"][0]["title"] == "spec.pdf"
    assert dossier["favorites"][0]["local_id"] is None


# ---------------------------------------------------------------------------
# 10. watcher (kqueue, recall, journal) & api/server hardening
# ---------------------------------------------------------------------------


def test_kqueue_watcher_cloexec_delete_purge_and_concurrent_close(tmp_path: Path):
    f1 = tmp_path / "message_0.db"
    f1.write_bytes(b"hello")
    sym = tmp_path / "sym.db"
    sym.symlink_to(f1)

    with VnodeWatch(tmp_path, auto_rescan=False) as watcher:
        with pytest.raises(OSError):
            watcher.watch_file(sym)

        watcher.watch_file(f1, VnodeFlags.NOTE_WRITE | VnodeFlags.NOTE_DELETE)
        for fd in watcher.handles.values():
            assert os.get_inheritable(fd) is False

        # Deletion purges path from watches & _last_event_time
        f1.unlink()
        ev = watcher.emit_event(f1, VnodeFlags.NOTE_DELETE)
        assert ev is not None
        assert f1.resolve() not in watcher.watches
        assert f1.resolve() not in watcher._last_event_time

        # Concurrent close while wait() is blocking returns False cleanly
        def close_soon():
            time.sleep(0.05)
            watcher.close()

        t = threading.Thread(target=close_soon)
        t.start()
        assert watcher.wait(timeout=2.0) is False
        t.join()

        # rescan() after close is a safe no-op
        watcher.rescan()
        assert watcher.handles == {}
        assert watcher.watches == {}

    # Atomic file replacement (os.replace) keeps replaced DB watched after wait()
    target_db = tmp_path / "message_0.db"
    target_db.write_bytes(b"v1")
    with VnodeWatch(tmp_path, auto_rescan=True, debounce_interval_ms=0.0) as awatcher:
        if awatcher._queue is not None:
            assert target_db.resolve() in awatcher.handles
            old_inode = target_db.stat().st_ino
            staged = tmp_path / "message_0.db.tmp"
            staged.write_bytes(b"v2-replaced")
            os.replace(staged, target_db)
            assert target_db.stat().st_ino != old_inode
            assert awatcher.wait(timeout=0.5) is True
            assert target_db.resolve() in awatcher.watches
            assert target_db.resolve() in awatcher.handles

            # Subsequent write on new inode is still detected
            with target_db.open("ab") as fh:
                fh.write(b"-more")
            assert awatcher.wait(timeout=0.5) is True


def test_recall_and_journal_reject_direct_symlinks(tmp_path: Path):
    real_db = tmp_path / "real.sqlite"
    real_db.write_bytes(b"")
    sym_db = tmp_path / "sym.sqlite"
    sym_db.symlink_to(real_db)

    with pytest.raises(OSError):
        EventJournal(sym_db)
    with pytest.raises(OSError):
        RecallArchive(tmp_path, archive_path=sym_db)


def test_recall_and_journal_closing_and_none_create_time(tmp_path: Path):
    # Spy on sqlite3.connect to ensure every connection is closed cleanly
    opened_conns = []
    real_connect = sqlite3.connect

    def tracked_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        orig_close = conn.close
        state = {"closed": False}

        class ConnWrapper:
            def __getattr__(self, name):
                return getattr(conn, name)

            def __enter__(self):
                return conn.__enter__()

            def __exit__(self, *a):
                return conn.__exit__(*a)

            def close(self):
                state["closed"] = True
                return orig_close()

        opened_conns.append(state)
        return ConnWrapper()

    # None create_time in messages handled cleanly by RecallArchive
    reader = MagicMock()
    reader.get_messages.return_value = {
        "messages": [
            {"server_id": 10, "sender": "alice", "content": "msg", "create_time": None, "type": 1},
            {"server_id": 11, "sender": "sys", "content": "alice 撤回了一条消息", "create_time": None, "type": 10000},
        ]
    }

    with patch("wechat_mcp.watcher.recall.sqlite3.connect", side_effect=tracked_connect):
        archive = RecallArchive(tmp_path, reader=reader)
        detected = archive.scan("wxid_alice")
        assert len(detected) == 1
        assert len(archive.list_recalls(limit=-5, offset=-2)) == 1
        assert archive.get_recall_stats()["total"] == 1

    assert opened_conns and all(c["closed"] for c in opened_conns)

    # EventJournal closes every connection and executes PRAGMA journal_mode = WAL only in _init_db
    j_conns = []

    def tracked_j_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        orig_close = conn.close
        state = {"closed": False}

        class JWrap:
            def __getattr__(self, name):
                return getattr(conn, name)

            def __enter__(self):
                return conn.__enter__()

            def __exit__(self, *a):
                return conn.__exit__(*a)

            def close(self):
                state["closed"] = True
                return orig_close()

        j_conns.append(state)
        return JWrap()

    with patch("wechat_mcp.watcher.journal.sqlite3.connect", side_effect=tracked_j_connect):
        journal = EventJournal(tmp_path / "events.sqlite", max_retries=0)
        assert journal.max_retries == 1
        assert journal.append("msg", "room1@chatroom", {"ok": True}) == 1
        assert len(journal.drain(limit=10)) == 1
        assert journal.head()["head_cursor"] == "1"
        assert journal.groups == ["room1@chatroom"]

    assert j_conns and all(c["closed"] for c in j_conns)


def test_api_server_hardening(tmp_path: Path):
    # Blank api_token rejected
    reader = HistoryReader(tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        create_api_app(reader=reader, api_token="   ")
    reader.shards.close()

    # Symlinked recall archive is skipped cleanly
    real_recall = tmp_path / "real_recall.sqlite"
    real_recall.write_bytes(b"")
    (tmp_path / "recall-archive.sqlite").symlink_to(real_recall)

    # POST /api/sync error redaction & lifespan shard closing
    dec_dir = tmp_path / "dec"
    dec_dir.mkdir()
    cfg = Config(
        db_dir=tmp_path,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=dec_dir,
        wechat_base_dir=tmp_path,
        decoded_image_dir=tmp_path / "imgs",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_test_api",
    )
    app_reader = HistoryReader(dec_dir)
    app = create_api_app(config=cfg, reader=app_reader, api_token=TEST_API_TOKEN)

    fake_wxid = "wxid_" + "fakeuser123456"
    with patch(
        "wechat_mcp.api.server.SyncManager",
        side_effect=RuntimeError(f"sync failed for {fake_wxid} at /Users/developer_name/secret?token=abc"),
    ):
        with authenticated_api_client(app) as client:
            # Int64 overflow returns 422 instead of 500
            assert client.get("/api/chats/wxid_alice/messages?since_id=9223372036854775808").status_code == 422
            assert client.get("/api/chats/wxid_alice/messages?since_time=9223372036854775808").status_code == 422
            assert client.get("/api/chats/wxid_alice/messages?limit=9223372036854775808").status_code == 422

            # Out-of-int64-range /api/favorites?type=... returns clean 200 empty (never 500)
            fav_dir = dec_dir / "favorite"
            fav_dir.mkdir(exist_ok=True)
            with sqlite3.connect(fav_dir / "favorite.db") as fdb:
                fdb.execute("CREATE TABLE fav_db_item(local_id INT, server_id INT, type INT, update_time INT, content TEXT);")
                fdb.commit()
            fav_over = client.get("/api/favorites?type=99999999999999999999")
            assert fav_over.status_code == 200
            assert fav_over.json()["total"] == 0

            res = client.post("/api/sync")
            assert res.status_code == 200
            log_text = " ".join(res.json()["log"])
            assert fake_wxid not in log_text
            assert "developer_name" not in log_text
            assert "token=abc" not in log_text

    # Lifespan closes reader.shards on TestClient exit
    close_spy = MagicMock(wraps=app_reader.shards.close)
    app_reader.shards.close = close_spy
    with authenticated_api_client(app):
        pass
    close_spy.assert_called_once()
