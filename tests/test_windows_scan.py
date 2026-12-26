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

"""Offline unit tests for the Windows ctypes process-memory key scanner."""
from __future__ import annotations

import json
import os
import struct
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from chatvault_mcp.cli import main
from chatvault_mcp.crypto import windows_scan
from chatvault_mcp.crypto.codec_ctx import CODEC_CTX_SIG
from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db

KEY_A = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
KEY_B = bytes.fromhex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
SALT_A = bytes(range(0x10, 0x20))
SALT_B = bytes(range(0xA0, 0xB0))


class FakeReader:
    """In-memory WindowsProcessReader fake over explicit address segments."""

    def __init__(
        self,
        segments: Sequence[Tuple[int, bytes]],
        *,
        regions: Optional[Sequence[windows_scan.MemoryRegion]] = None,
        unreadable: Sequence[Tuple[int, int]] = (),
        on_read: Optional[Callable[[int, int, int], None]] = None,
    ):
        self.segments = [(base, bytes(data)) for base, data in segments]
        if regions is None:
            self.regions = [
                windows_scan.MemoryRegion(base, len(data)) for base, data in self.segments
            ]
        else:
            self.regions = list(regions)
        self.unreadable = list(unreadable)
        self.on_read = on_read
        self.read_calls: List[Tuple[int, int]] = []

    def list_regions(self) -> List[windows_scan.MemoryRegion]:
        return list(self.regions)

    def read(self, address: int, size: int) -> Optional[bytes]:
        call_index = len(self.read_calls)
        self.read_calls.append((address, size))
        if self.on_read is not None:
            self.on_read(call_index, address, size)
        if size <= 0:
            return None
        for bad_start, bad_end in self.unreadable:
            if address < bad_end and address + size > bad_start:
                return None
        for base, data in self.segments:
            if base <= address < base + len(data):
                start = address - base
                return data[start : start + size]
        return None

    def close(self) -> None:
        pass


def _make_db(db_dir: Path, rel: str, key: bytes, salt: bytes) -> Path:
    db_path = db_dir / rel
    db_path.parent.mkdir(parents=True, exist_ok=True)
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);",
        output_path=db_path,
        salt=salt,
    )
    return db_path


def _keyspec(key: bytes, salt: bytes) -> bytes:
    return f"x'{key.hex()}{salt.hex()}'".encode("ascii")


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    return bytes(value ^ mask[index % len(mask)] for index, value in enumerate(data))


def test_discover_windows_db_storage_from_ini_and_documents(tmp_path: Path):
    appdata = tmp_path / "AppData" / "Roaming"
    config_dir = appdata / "Tencent" / "xwechat" / "config"
    config_dir.mkdir(parents=True)
    (config_dir / "unreadable-dir.ini").mkdir()

    moved_root = tmp_path / "moved-root"
    moved_db = moved_root / "xwechat_files" / "wxid_moved_1234" / "db_storage"
    (moved_db / "session").mkdir(parents=True)
    moved_session = moved_db / "session" / "session.db"
    moved_session.write_bytes(b"x")
    os.utime(moved_session, (2_000_000_000, 2_000_000_000))
    (config_dir / "hash.ini").write_text(str(moved_root), encoding="utf-8")

    home = tmp_path / "home"
    doc_db = home / "Documents" / "xwechat_files" / "wxid_doc_5678" / "db_storage"
    (doc_db / "session").mkdir(parents=True)
    doc_session = doc_db / "session" / "session.db"
    doc_session.write_bytes(b"y")
    os.utime(doc_session, (1_900_000_000, 1_900_000_000))

    storages = windows_scan.discover_windows_db_storages(appdata=appdata, home=home)
    assert storages == [moved_db, doc_db]
    assert windows_scan.discover_windows_db_storage(appdata=appdata, home=home) == moved_db
    assert (
        windows_scan.discover_windows_db_storage(
            appdata=tmp_path / "missing-appdata", home=tmp_path / "missing-home"
        )
        is None
    )


def test_discover_weixin_pid_uses_tasklist_and_handles_errors(monkeypatch):
    monkeypatch.setattr(windows_scan.sys, "platform", "win32")
    tasklist = MagicMock(
        returncode=0,
        stdout=(
            '"Weixin.exe","111","Console","1","10,000 K"\n'
            '"Weixin.exe","222","Console","1","250,000 K"\n'
        ),
    )
    with patch("chatvault_mcp.crypto.windows_scan.subprocess.run", return_value=tasklist):
        assert windows_scan.discover_weixin_pid() == 222
    with patch("chatvault_mcp.crypto.windows_scan.subprocess.run", side_effect=OSError("missing")):
        assert windows_scan.discover_weixin_pid() is None


def test_extract_windows_keys_legacy_plaintext(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)
    memory = b"\x00" * 64 + _keyspec(KEY_A, SALT_A) + b"\x00" * 64
    reader = FakeReader([(0x100000000, memory)])
    result = windows_scan.extract_windows_keys(db_dir, pid=1234, reader=reader)
    assert result == {"message/message_0.db": KEY_A.hex()}


def test_extract_windows_keys_codec_ctx_xor_masked(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "session/session.db", KEY_A, SALT_A)

    mask = bytes((i * 37 + 11) & 0xFF for i in range(32))
    masked_key = _xor_repeat(KEY_A, mask)
    masked_keyspec = _xor_repeat(_keyspec(KEY_A, SALT_A), mask)

    codec_base = 0x200000000
    codec_buf = bytearray(256)
    pos = 16
    codec_buf[pos : pos + len(CODEC_CTX_SIG)] = CODEC_CTX_SIG
    struct.pack_into("<Q", codec_buf, pos + 60, 0x300000000)  # kdf_salt ptr
    struct.pack_into("<Q", codec_buf, pos + 92, 0x400000000)  # read cipher_ctx ptr

    cipher_ctx = bytearray(48)
    struct.pack_into("<Q", cipher_ctx, 8, 0x500000000)   # key ptr
    struct.pack_into("<Q", cipher_ctx, 32, 0x600000000)  # keyspec ptr

    reader = FakeReader(
        [
            (codec_base, bytes(codec_buf)),
            (0x300000000, SALT_A),
            (0x400000000, bytes(cipher_ctx)),
            (0x500000000, masked_key),
            (0x600000000, masked_keyspec),
        ]
    )
    result = windows_scan.extract_windows_keys(db_dir, pid=1234, reader=reader)
    assert result == {"session/session.db": KEY_A.hex()}


def test_extract_windows_keys_config_cipher_layout(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "contact/contact.db", KEY_B, SALT_B)

    base = 0x100000000
    region_size = 0x4000
    buf = bytearray(region_size)
    needle_offset = 0x100
    needle_addr = base + needle_offset
    buf[needle_offset : needle_offset + len(windows_scan.CONFIG_CIPHER_NAME)] = (
        windows_scan.CONFIG_CIPHER_NAME
    )

    pair_offset = 0x400
    struct.pack_into(
        "<QQ",
        buf,
        pair_offset,
        needle_addr,
        len(windows_scan.CONFIG_CIPHER_NAME),
    )
    config_ptr = base + 0x800
    struct.pack_into("<Q", buf, pair_offset + 0x18, config_ptr)

    blob_offset = 0x1000
    blob_ptr = base + blob_offset
    masked_blob = _xor_repeat(
        _keyspec(KEY_B, SALT_B), windows_scan.CONFIG_CIPHER_XOR_MASK
    )
    buf[blob_offset : blob_offset + len(masked_blob)] = masked_blob
    blob_obj_offset = 0x800 + 0x88
    struct.pack_into("<Q", buf, blob_obj_offset + 0x08, blob_ptr)
    struct.pack_into("<Q", buf, blob_obj_offset + 0x10, len(masked_blob))

    reader = FakeReader([(base, bytes(buf))])
    result = windows_scan.extract_windows_keys(db_dir, pid=1234, reader=reader)
    assert result == {"contact/contact.db": KEY_B.hex()}


def test_extract_windows_keys_wrong_key_and_no_candidates_return_empty(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)

    wrong_key = bytes(b ^ 0x55 for b in KEY_A)
    wrong_mem = _keyspec(wrong_key, SALT_A)
    assert (
        windows_scan.extract_windows_keys(
            db_dir,
            pid=1234,
            reader=FakeReader([(0x100000000, wrong_mem)]),
        )
        == {}
    )
    assert (
        windows_scan.extract_windows_keys(
            db_dir,
            pid=1234,
            reader=FakeReader([(0x100000000, b"\x00" * 4096)]),
        )
        == {}
    )
    assert windows_scan.extract_windows_keys(tmp_path / "missing", pid=1234) == {}


def test_extract_windows_keys_skips_unreadable_pages_and_huge_regions(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)

    good_base = 0x100000000
    region = bytearray(8192)
    keyspec = _keyspec(KEY_A, SALT_A)
    region[4096 : 4096 + len(keyspec)] = keyspec
    huge_base = 0x200000000
    huge_size = windows_scan.MAX_REGION_SCAN_BYTES + 4096
    reader = FakeReader(
        [(good_base, bytes(region))],
        regions=[
            windows_scan.MemoryRegion(huge_base, huge_size),
            windows_scan.MemoryRegion(good_base, len(region)),
        ],
        unreadable=[(good_base, good_base + 4096)],
    )
    result = windows_scan.extract_windows_keys(db_dir, pid=1234, reader=reader)
    assert result == {"message/message_0.db": KEY_A.hex()}
    assert all(address != huge_base for address, _size in reader.read_calls)


def test_extract_windows_keys_timeout_returns_already_found(tmp_path: Path, monkeypatch):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)
    _make_db(db_dir, "message/message_1.db", KEY_B, SALT_B)

    chunk = windows_scan.CHUNK_SIZE
    data = bytearray(chunk * 2)
    keyspec = _keyspec(KEY_A, SALT_A)
    data[1024 : 1024 + len(keyspec)] = keyspec
    clock = [0.0]

    def advance_on_second_read(call_index: int, _address: int, _size: int) -> None:
        if call_index == 1:
            clock[0] = 1000.0

    monkeypatch.setattr(windows_scan.time, "monotonic", lambda: clock[0])
    reader = FakeReader(
        [(0x100000000, bytes(data))],
        regions=[windows_scan.MemoryRegion(0x100000000, len(data))],
        on_read=advance_on_second_read,
    )
    result = windows_scan.extract_windows_keys(
        db_dir, pid=1234, timeout_seconds=45, reader=reader
    )
    assert result == {"message/message_0.db": KEY_A.hex()}
    assert clock[0] == 1000.0


def test_extract_windows_keys_non_windows_without_reader_does_not_crash(
    tmp_path: Path, monkeypatch
):
    db_dir = tmp_path / "db_storage"
    _make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)
    monkeypatch.setattr(windows_scan.sys, "platform", "linux")
    assert windows_scan.extract_windows_keys(db_dir, pid=1234) == {}
    with pytest.raises(OSError):
        windows_scan.Win32ProcessReader(1234)


@pytest.mark.parametrize("method", ["auto", "vm"])
def test_cli_keys_windows_routes_to_ctypes_scan(
    tmp_path: Path, method: str
) -> None:
    db_dir = tmp_path / "db_storage"
    (db_dir / "message").mkdir(parents=True)
    keys_out = tmp_path / "keys.json"
    fake_key = "0123456789abcdef" * 4
    fake_keys = {"message/message_0.db": fake_key}
    runner = CliRunner()

    with (
        patch("chatvault_mcp.cli.sys.platform", "win32"),
        patch(
            "chatvault_mcp.crypto.windows_scan.discover_weixin_pid",
            return_value=4321,
        ),
        patch(
            "chatvault_mcp.crypto.windows_scan.extract_windows_keys",
            return_value=fake_keys,
        ) as extract,
        patch(
            "chatvault_mcp.crypto.lldb_keys.find_wechat_pid",
            side_effect=AssertionError("macOS PID discovery must not run on Windows"),
        ),
        patch(
            "chatvault_mcp.crypto.lldb_keys.run_lldb_extraction",
            side_effect=AssertionError("LLDB must not run on Windows"),
        ),
    ):
        result = runner.invoke(
            main,
            [
                "keys",
                "--method",
                method,
                "--output",
                str(keys_out),
                "--db-dir",
                str(db_dir),
                "--timeout",
                "7",
            ],
        )

    assert result.exit_code == 0, result.output
    assert "Successfully extracted 1 keys" in result.output
    assert fake_key not in result.output
    extract.assert_called_once_with(db_dir.resolve(), pid=4321, timeout_seconds=7)
    stored = json.loads(keys_out.read_text(encoding="utf-8"))
    assert stored["message/message_0.db"]["enc_key"] == fake_key


def test_cli_keys_windows_lldb_method_reports_unsupported(tmp_path: Path) -> None:
    db_dir = tmp_path / "db_storage"
    db_dir.mkdir()
    runner = CliRunner()
    with (
        patch("chatvault_mcp.cli.sys.platform", "win32"),
        patch(
            "chatvault_mcp.crypto.windows_scan.discover_weixin_pid",
            side_effect=AssertionError("PID discovery must not run for unsupported --method lldb"),
        ),
        patch(
            "chatvault_mcp.crypto.windows_scan.extract_windows_keys",
            return_value={},
        ) as extract,
    ):
        result = runner.invoke(
            main,
            [
                "keys",
                "--method",
                "lldb",
                "--output",
                str(tmp_path / "keys.json"),
                "--db-dir",
                str(db_dir),
            ],
        )
    assert result.exit_code == 1
    assert "LLDB key extraction is only supported on macOS" in result.output
    extract.assert_not_called()


def test_cli_keys_windows_not_running(tmp_path: Path) -> None:
    runner = CliRunner()
    with (
        patch("chatvault_mcp.cli.sys.platform", "win32"),
        patch("chatvault_mcp.crypto.windows_scan.discover_weixin_pid", return_value=None),
        patch(
            "chatvault_mcp.crypto.windows_scan.extract_windows_keys",
            side_effect=AssertionError("must not scan without a Weixin.exe process"),
        ),
    ):
        result = runner.invoke(
            main,
            ["keys", "--method", "auto", "--db-dir", str(tmp_path), "--output", str(tmp_path / "keys.json")],
        )
    assert result.exit_code == 1
    assert "WeChat process is not running" in result.output


def test_cli_keys_windows_no_keys_found(tmp_path: Path) -> None:
    runner = CliRunner()
    db_dir = tmp_path / "db_storage"
    db_dir.mkdir()
    with (
        patch("chatvault_mcp.cli.sys.platform", "win32"),
        patch("chatvault_mcp.crypto.windows_scan.discover_weixin_pid", return_value=9999),
        patch("chatvault_mcp.crypto.windows_scan.extract_windows_keys", return_value={}) as extract,
    ):
        result = runner.invoke(
            main,
            ["keys", "--method", "vm", "--db-dir", str(db_dir), "--output", str(tmp_path / "keys.json")],
        )
    assert result.exit_code == 0, result.output
    assert "no matching database keys were found" in result.output
    extract.assert_called_once_with(db_dir.resolve(), pid=9999, timeout_seconds=180)
