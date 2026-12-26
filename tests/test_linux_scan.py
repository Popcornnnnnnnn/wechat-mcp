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

"""Synthetic tests for Linux /proc memory key scanning and CLI routing."""
from __future__ import annotations

import json
import os
import struct
from pathlib import Path
from typing import Any, List, Optional, Tuple
from unittest.mock import patch

from click.testing import CliRunner
import pytest

from chatvault_mcp.cli import main
from chatvault_mcp.crypto import linux_scan
from chatvault_mcp.crypto.codec_recovery import (
    CIPHER_CTX_KEYSPEC_PTR_OFFSET,
    CIPHER_CTX_KEY_PTR_OFFSET,
    CODEC_CTX_CIPHER_CTX_PTR_OFFSETS,
    CODEC_CTX_SALT_PTR_OFFSETS,
    CODEC_CTX_SIG,
)
from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db

KEY_A = bytes(range(32))
KEY_B = bytes(range(32, 64))
WRONG_KEY = b"\x11" * 32
SALT_A = bytes(range(16, 32))
SALT_B = bytes(range(32, 48))
WRONG_SALT = bytes(reversed(SALT_A))


class FakeProcReader:
    """In-memory proc reader mimicking smaps/maps + /proc/<pid>/mem."""

    def __init__(
        self,
        *,
        smaps: Optional[str] = None,
        maps: Optional[str] = None,
        memory: Optional[List[Tuple[int, bytes]]] = None,
        proc_root: Optional[Path] = None,
        read_limit: Optional[int] = None,
        clock: Optional[Any] = None,
    ) -> None:
        self.smaps = smaps
        self.maps = maps
        self.memory = memory or []
        self.proc_root = proc_root
        self.read_limit = read_limit
        self.clock = clock
        self.calls = 0
        self.closed = False

    def read_smaps(self, pid: int) -> Optional[str]:
        return self.smaps

    def read_maps(self, pid: int) -> Optional[str]:
        return self.maps

    def read_mem(self, pid: int, address: int, length: int) -> bytes:
        self.calls += 1
        if self.clock is not None and self.calls >= 2:
            self.clock.value = self.clock.timeout_value
        if self.read_limit is not None:
            length = min(length, self.read_limit)
        for start, data in self.memory:
            if start <= address < start + len(data):
                offset = address - start
                return data[offset : offset + length]
        return b""

    def close(self) -> None:
        self.closed = True


class FakeClock:
    def __init__(self, timeout_value: float = 100.0) -> None:
        self.value = 0.0
        self.timeout_value = timeout_value

    def monotonic(self) -> float:
        return self.value


def make_db(db_dir: Path, rel_path: str, key: bytes, salt: bytes) -> Path:
    output = db_dir / rel_path
    output.parent.mkdir(parents=True, exist_ok=True)
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE sample(id INT); INSERT INTO sample VALUES(1);",
        output_path=output,
        salt=salt,
    )
    return output


def smaps_entry(start: int, size: int, *, rss_kb: int = 4, perms: str = "rw-p", path: str = "") -> str:
    suffix = f" {path}" if path else ""
    return (
        f"{start:x}-{start + size:x} {perms} 00000000 00:00 0{suffix}\n"
        f"Rss: {rss_kb} kB\n"
    )


def maps_entry(start: int, size: int, *, perms: str = "rw-p", path: str = "") -> str:
    suffix = f" {path}" if path else ""
    return f"{start:x}-{start + size:x} {perms} 00000000 00:00 0{suffix}\n"


def plaintext_keyspec(key: bytes, salt: bytes) -> bytes:
    return f"x'{key.hex()}{salt.hex()}'".encode("ascii")


def test_constants_and_import_are_pure_python():
    assert linux_scan.CHUNK_SIZE == 4 * 1024 * 1024
    assert linux_scan._OVERLAP_BYTES == 512
    assert len(linux_scan._MASKED_KEYSPEC_XOR_MASK) == 32


def test_plaintext_keyspec_matches_and_does_not_log_key(tmp_path: Path, caplog: pytest.LogCaptureFixture):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    base = 0x10000000
    payload = b"\x00" * 40 + plaintext_keyspec(KEY_A, SALT_A) + b"\xff" * 30
    reader = FakeProcReader(
        smaps=smaps_entry(base, len(payload)),
        memory=[(base, payload)],
    )
    with caplog.at_level("INFO"):
        found = linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader)
    assert found == {"contact/contact.db": KEY_A.hex()}
    assert KEY_A.hex() not in caplog.text
    assert reader.closed is True


def test_xor_masked_keyspec_matches_at_any_mask_alignment(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "session/session.db", KEY_A, SALT_A)
    literal = plaintext_keyspec(KEY_A, SALT_A)
    for align in (0, 7, 31):
        masked = bytes(
            byte ^ linux_scan._MASKED_KEYSPEC_XOR_MASK[(align + i) % 32]
            for i, byte in enumerate(literal)
        )
        base = 0x11000000
        payload = b"\xcc" * 11 + masked + b"\xdd" * 17
        reader = FakeProcReader(
            smaps=smaps_entry(base, len(payload)),
            memory=[(base, payload)],
        )
        found = linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader)
        assert found == {"session/session.db": KEY_A.hex()}, align


def test_codec_ctx_recovers_arbitrary_xor_masked_key_and_keyspec(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "message/message_0.db", KEY_A, SALT_A)
    mask32 = bytes((i * 37 + 11) & 0xFF for i in range(32))
    masked_key = bytes(KEY_A[i] ^ mask32[i] for i in range(32))
    raw_keyspec = plaintext_keyspec(KEY_A, SALT_A)
    masked_keyspec = bytes(raw_keyspec[i] ^ mask32[i % 32] for i in range(len(raw_keyspec)))
    assert masked_key != KEY_A
    assert not masked_keyspec.startswith(b"x'")

    base = 0x20000000
    buf = bytearray(0x400)
    ctx_pos = 16
    salt_off = 0x100
    cipher_off = 0x140
    key_off = 0x180
    keyspec_off = 0x1C0
    buf[ctx_pos : ctx_pos + len(CODEC_CTX_SIG)] = CODEC_CTX_SIG
    buf[salt_off : salt_off + 16] = SALT_A
    struct.pack_into("<Q", buf, ctx_pos + CODEC_CTX_SALT_PTR_OFFSETS[0], base + salt_off)
    struct.pack_into("<Q", buf, ctx_pos + CODEC_CTX_CIPHER_CTX_PTR_OFFSETS[0], base + cipher_off)
    cipher_ctx = bytearray(48)
    struct.pack_into("<Q", cipher_ctx, CIPHER_CTX_KEY_PTR_OFFSET, base + key_off)
    struct.pack_into("<Q", cipher_ctx, CIPHER_CTX_KEYSPEC_PTR_OFFSET, base + keyspec_off)
    buf[cipher_off : cipher_off + 48] = cipher_ctx
    buf[key_off : key_off + 32] = masked_key
    buf[keyspec_off : keyspec_off + 99] = masked_keyspec

    reader = FakeProcReader(
        smaps=smaps_entry(base, len(buf)),
        memory=[(base, bytes(buf))],
    )
    found = linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader)
    assert found == {"message/message_0.db": KEY_A.hex()}


def test_wrong_key_or_salt_is_rejected(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    base = 0x12000000
    payload = (
        plaintext_keyspec(WRONG_KEY, SALT_A)
        + b"---"
        + plaintext_keyspec(KEY_A, WRONG_SALT)
        + b"---"
        + b"x'" + b"zz" * 48 + b"'"
    )
    reader = FakeProcReader(
        smaps=smaps_entry(base, len(payload)),
        memory=[(base, payload)],
    )
    assert linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader) == {}


def test_unreadable_empty_special_and_short_read_mappings(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    base_unreadable = 0x13000000
    base_readable = 0x13010000
    base_vvar = 0x13020000
    readable_payload = b"\x00" * 10 + plaintext_keyspec(KEY_A, SALT_A) + b"\x00" * 20
    vvar_payload = plaintext_keyspec(KEY_A, SALT_A)
    smaps = (
        smaps_entry(base_unreadable, 0x10000, rss_kb=8)
        + smaps_entry(base_readable, len(readable_payload), rss_kb=8)
        + smaps_entry(base_vvar, len(vvar_payload), rss_kb=8, path="[vvar]")
    )
    reader = FakeProcReader(
        smaps=smaps,
        memory=[(base_readable, readable_payload), (base_vvar, vvar_payload)],
        read_limit=23,
    )
    found = linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader)
    assert found == {"contact/contact.db": KEY_A.hex()}
    assert reader.calls > 1


def test_maps_fallback_when_smaps_unavailable_and_rss_zero_skipped(tmp_path: Path):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    base = 0x14000000
    payload = plaintext_keyspec(KEY_A, SALT_A)
    reader = FakeProcReader(
        smaps=smaps_entry(base, len(payload), rss_kb=0),
        maps=maps_entry(base, len(payload)),
        memory=[(base, payload)],
    )
    assert linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader) == {
        "contact/contact.db": KEY_A.hex()
    }

    reader_rss_zero = FakeProcReader(
        smaps=smaps_entry(base, len(payload), rss_kb=0),
        maps=None,
        memory=[(base, payload)],
    )
    assert linux_scan.extract_linux_keys(db_dir, pid=1234, proc_reader=reader_rss_zero) == {}


def test_timeout_returns_already_found_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    make_db(db_dir, "session/session.db", KEY_B, SALT_B)
    base_a = 0x15000000
    base_b = 0x15100000
    payload_a = plaintext_keyspec(KEY_A, SALT_A)
    payload_b = plaintext_keyspec(KEY_B, SALT_B)
    clock = FakeClock(timeout_value=100.0)
    monkeypatch.setattr(linux_scan.time, "monotonic", clock.monotonic)
    reader = FakeProcReader(
        smaps=smaps_entry(base_a, len(payload_a)) + smaps_entry(base_b, len(payload_b)),
        memory=[(base_a, payload_a), (base_b, payload_b)],
        clock=clock,
    )
    found = linux_scan.extract_linux_keys(db_dir, pid=1234, timeout_seconds=10, proc_reader=reader)
    assert found == {"contact/contact.db": KEY_A.hex()}
    assert clock.value >= 100.0


def test_no_process_no_db_and_invalid_db_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_dir = tmp_path / "db_storage"
    make_db(db_dir, "contact/contact.db", KEY_A, SALT_A)
    monkeypatch.setattr(linux_scan, "discover_wechat_pid", lambda proc_root=None: None)
    with pytest.raises(RuntimeError, match="WeChat process is not running"):
        linux_scan.extract_linux_keys(db_dir, pid=None, proc_reader=FakeProcReader())

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert linux_scan.extract_linux_keys(empty_dir, pid=1234, proc_reader=FakeProcReader()) == {}

    not_dir = tmp_path / "not_a_dir"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="db_dir"):
        linux_scan.extract_linux_keys(not_dir, pid=1234, proc_reader=FakeProcReader())


def test_discover_wechat_pid_reads_comm_and_cmdline_excluding_self(tmp_path: Path):
    proc_root = tmp_path / "proc"
    proc_root.mkdir()

    def add_proc(pid: int, comm: str, cmdline: bytes = b"", rss_kb: int = 0) -> None:
        d = proc_root / str(pid)
        d.mkdir()
        (d / "comm").write_text(comm + "\n", encoding="utf-8")
        if cmdline:
            (d / "cmdline").write_bytes(cmdline)
        if rss_kb:
            (d / "status").write_text(f"Name:\twechat\nVmRSS:\t{rss_kb} kB\n", encoding="utf-8")

    add_proc(os.getpid(), "wechat", rss_kb=999999)
    add_proc(201, "wxocr", cmdline=b"/opt/wechat/wxocr\x00", rss_kb=99999)
    add_proc(202, "wechat", rss_kb=1000)
    add_proc(203, "WeChat", rss_kb=50000)
    add_proc(204, "helper", cmdline=b"/opt/wechat/wechat\x00--foo", rss_kb=2000)

    assert linux_scan.discover_wechat_pid(proc_root=proc_root) == 203
    assert linux_scan.discover_wechat_pid(proc_root=tmp_path / "missing") is None
    empty_proc = tmp_path / "empty_proc"
    empty_proc.mkdir()
    assert linux_scan.discover_wechat_pid(proc_root=empty_proc) is None


def test_discover_linux_db_storage_candidates(tmp_path: Path):
    home_doc = tmp_path / "home_doc"
    db_doc = home_doc / "文档" / "xwechat_files" / "wxid_test_abcd" / "db_storage"
    db_doc.mkdir(parents=True)
    assert linux_scan.discover_linux_db_storage(home=home_doc) == db_doc

    home_root = tmp_path / "home_root"
    db_root = home_root / "xwechat_files" / "wxid_test_efgh" / "db_storage"
    db_root.mkdir(parents=True)
    assert linux_scan.discover_linux_db_storage(home=home_root) == db_root

    empty_home = tmp_path / "home_empty"
    empty_home.mkdir()
    assert linux_scan.discover_linux_db_storage(home=empty_home) is None


@pytest.mark.parametrize("method", ["auto", "vm"])
def test_cli_keys_linux_routes_to_linux_scanner(tmp_path: Path, method: str):
    fake_key = "ab" * 32
    fake_keys = {"message/message_0.db": fake_key}
    keys_out = tmp_path / f"linux_{method}_keys.json"
    runner = CliRunner()
    with (
        patch("chatvault_mcp.cli.sys.platform", "linux"),
        patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=4321),
        patch("chatvault_mcp.crypto.linux_scan.extract_linux_keys", return_value=fake_keys) as extract,
        patch(
            "chatvault_mcp.crypto.lldb_keys.run_lldb_extraction",
            side_effect=AssertionError("lldb must not run on Linux"),
        ),
        patch(
            "chatvault_mcp.crypto.vm_scan.scan_process_keys",
            side_effect=AssertionError("vm_scan must not run on Linux"),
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
                str(tmp_path),
            ],
        )
    assert result.exit_code == 0, result.output
    assert "Successfully extracted 1 keys" in result.output
    assert fake_key[:16] not in result.output
    assert extract.call_args.kwargs["pid"] == 4321
    assert Path(extract.call_args.kwargs["db_dir"]).resolve() == tmp_path.resolve()
    stored = json.loads(keys_out.read_text(encoding="utf-8"))
    assert stored["message/message_0.db"] == {"enc_key": fake_key}
    if os.name != "nt":
        assert keys_out.stat().st_mode & 0o777 == 0o600


def test_cli_keys_linux_autodiscovers_db_storage_and_reports_missing_process(tmp_path: Path):
    fake_keys = {"contact/contact.db": "cd" * 32}
    keys_out = tmp_path / "linux_acct_keys.json"
    runner = CliRunner()
    with (
        patch("chatvault_mcp.cli.sys.platform", "linux"),
        patch("chatvault_mcp.cli.load_config", side_effect=Exception("no config")),
        patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=9876),
        patch("chatvault_mcp.crypto.linux_scan.discover_linux_db_storage", return_value=tmp_path) as discover_db,
        patch("chatvault_mcp.crypto.linux_scan.extract_linux_keys", return_value=fake_keys) as extract,
    ):
        result = runner.invoke(main, ["keys", "--method", "auto", "--output", str(keys_out)])
    assert result.exit_code == 0, result.output
    discover_db.assert_called_once()
    assert Path(extract.call_args.kwargs["db_dir"]) == tmp_path
    assert json.loads(keys_out.read_text(encoding="utf-8"))["contact/contact.db"]["enc_key"] == "cd" * 32

    with (
        patch("chatvault_mcp.cli.sys.platform", "linux"),
        patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=None),
    ):
        missing = runner.invoke(main, ["keys"])
    assert missing.exit_code == 1
    assert "WeChat process is not running" in missing.output


def test_cli_keys_linux_lldb_method_returns_clear_error(tmp_path: Path):
    runner = CliRunner()
    with (
        patch("chatvault_mcp.cli.sys.platform", "linux"),
        patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=4321),
    ):
        result = runner.invoke(
            main,
            ["keys", "--method", "lldb", "--db-dir", str(tmp_path), "--output", str(tmp_path / "k.json")],
        )
    assert result.exit_code == 1
    assert "not supported on Linux" in result.output
