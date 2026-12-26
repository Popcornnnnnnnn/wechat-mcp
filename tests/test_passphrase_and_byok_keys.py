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

"""Tests for SQLCipher 4 passphrase derivation, shadow bootstrap, BYOK import, and LLDB hooks."""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import create_empty_sqlite_db_with_reserve
from chatvault_mcp.crypto.decrypt import (
    PAGE_SZ,
    decrypt_database,
    derive_mac_key,
    encrypt_page,
)
from chatvault_mcp.crypto import lldb_keys
from chatvault_mcp.crypto.lldb_keys import (
    _capture_lldb_keys,
    get_evp_key_register,
    get_mode_key_registers,
    get_openssl_pbkdf_registers,
    get_pbkdf_passphrase_registers,
    get_sqlite3_key_registers,
    grab_mode_key_from_frame,
    run_lldb_extraction,
)
from chatvault_mcp.crypto.passphrase_keys import (
    SHADOW_SKIP_DIRS,
    ShadowWeChatBootstrap,
    _clear_immutable_flags,
    _collect_real_db_pages,
    derive_all_db_keys_from_passphrase,
    derive_db_key_from_passphrase,
    discover_external_key_sources,
    import_external_keys,
    inspect_shadow_bootstrap_risks,
    parse_passphrase_bytes,
)


def _make_synthetic_wechat_app(
    app_dir: Path,
    *,
    bundle_id: str = "com.tencent.xinWeChat",
    short_version: str = "4.1.10",
    build_version: str = "100",
) -> Path:
    """Create a minimal valid synthetic WeChat.app bundle for unit tests."""
    contents = app_dir / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    binary = macos / "WeChat"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    plist_data = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": short_version,
        "CFBundleVersion": build_version,
        "CFBundleExecutable": "WeChat",
    }
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump(plist_data, fh)
    return app_dir


def _write_passphrase_encrypted_db(
    db_path: Path,
    passphrase: bytes,
    salt: bytes,
    sql_script: str,
) -> bytes:
    """Create a real SQLCipher 4 encrypted shard using derive_db_key_from_passphrase + encrypt_page."""
    plain_path = db_path.with_suffix(".plain.tmp")
    create_empty_sqlite_db_with_reserve(plain_path)
    conn = sqlite3.connect(plain_path)
    try:
        conn.executescript(sql_script)
        conn.commit()
    finally:
        conn.close()

    enc_key = derive_db_key_from_passphrase(passphrase, salt)
    mac_key = derive_mac_key(enc_key, salt)
    plain_bytes = plain_path.read_bytes()
    plain_path.unlink()

    total_pages = len(plain_bytes) // PAGE_SZ
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with db_path.open("wb") as fout:
        for pgno in range(1, total_pages + 1):
            page = plain_bytes[(pgno - 1) * PAGE_SZ : pgno * PAGE_SZ]
            fout.write(
                encrypt_page(
                    enc_key,
                    mac_key,
                    page,
                    pgno,
                    salt=salt if pgno == 1 else None,
                )
            )
    return enc_key


@pytest.fixture
def synthetic_passphrase_storage(tmp_path: Path):
    """Build nested db_storage shards encrypted via a single 32-byte passphrase."""
    passphrase = bytes(range(0x10, 0x30))
    account_dir = tmp_path / "xwechat_files" / "wxid_mock_alice" if sys.platform == "win32" else (
        tmp_path
        / "Library"
        / "Containers"
        / "com.tencent.xinWeChat"
        / "Data"
        / "Documents"
        / "xwechat_files"
        / "wxid_mock_alice"
    )
    db_dir = account_dir / "db_storage"

    shards = {
        "contact/contact.db": (
            bytes.fromhex("11" * 16),
            "CREATE TABLE contact(id INTEGER PRIMARY KEY, nick TEXT); "
            "INSERT INTO contact VALUES (1, 'Alice');",
        ),
        "session/session.db": (
            bytes.fromhex("22" * 16),
            "CREATE TABLE SessionTable(username TEXT PRIMARY KEY, summary TEXT); "
            "INSERT INTO SessionTable VALUES ('wxid_mock_alice', 'Hello');",
        ),
        "message/message_0.db": (
            bytes.fromhex("33" * 16),
            "CREATE TABLE Msg(id INTEGER PRIMARY KEY, body TEXT); "
            "INSERT INTO Msg VALUES (1, 'Shard zero');",
        ),
        "message/nested/message_1.db": (
            bytes.fromhex("44" * 16),
            "CREATE TABLE Msg(id INTEGER PRIMARY KEY, body TEXT); "
            "INSERT INTO Msg VALUES (2, 'Nested shard');",
        ),
    }

    expected_keys: dict[str, bytes] = {}
    salts: dict[str, bytes] = {}
    for rel, (salt, sql) in shards.items():
        expected_keys[rel] = _write_passphrase_encrypted_db(db_dir / rel, passphrase, salt, sql)
        salts[rel] = salt

    # Plaintext SQLite file must be skipped by _collect_real_db_pages
    plain_db = db_dir / "plain" / "unencrypted.db"
    create_empty_sqlite_db_with_reserve(plain_db)

    # Sidecars, kvdb, sub-page files, and symlinks that must be skipped
    (db_dir / "message" / "message_0.db-wal").write_bytes(b"\x00" * PAGE_SZ)
    (db_dir / "message" / "message_0.db-shm").write_bytes(b"\x00" * PAGE_SZ)
    (db_dir / "kv").mkdir(parents=True, exist_ok=True)
    (db_dir / "kv" / "settings.kvdb").write_bytes(b"\x00" * PAGE_SZ)
    (db_dir / "kv" / "partial.db").write_bytes(b"short")

    outside_db = tmp_path / "outside.db"
    _write_passphrase_encrypted_db(
        outside_db,
        passphrase,
        bytes.fromhex("55" * 16),
        "CREATE TABLE t(x INT);",
    )

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    _write_passphrase_encrypted_db(
        outside_dir / "extra.db",
        passphrase,
        bytes.fromhex("66" * 16),
        "CREATE TABLE t(x INT);",
    )
    try:
        (db_dir / "symlinked.db").symlink_to(outside_db)
        (db_dir / "linked_dir").symlink_to(outside_dir)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise

    return account_dir, db_dir, passphrase, expected_keys, salts


# ---------------------------------------------------------------------------
# 1. Passphrase parsing & offline derivation
# ---------------------------------------------------------------------------


def test_parse_passphrase_bytes_formats_and_validation():
    raw = bytes(range(32))
    hex_str = raw.hex()

    assert parse_passphrase_bytes(raw) == raw
    assert parse_passphrase_bytes(bytearray(raw)) == raw
    assert parse_passphrase_bytes(hex_str) == raw
    assert parse_passphrase_bytes(f"  0x{hex_str.upper()}\n") == raw
    assert parse_passphrase_bytes(f"\t0X{hex_str}  ") == raw

    invalid_inputs = [
        b"",
        b"short",
        b"x" * 33,
        raw.hex().encode("ascii"),  # 64-byte raw bytes are rejected
        "",
        "   ",
        "0x",
        "abcd" * 15,  # 60 hex chars
        "abcd" * 17,  # 68 hex chars
        "zz" * 32,  # non-hex
        " ".join(["aa"] * 32),  # internal whitespace
        None,
        12345,
    ]
    for bad in invalid_inputs:
        with pytest.raises(ValueError):
            parse_passphrase_bytes(bad)  # type: ignore[arg-type]


def test_derive_db_key_from_passphrase_matches_sqlcipher4():
    passphrase = b"P" * 32
    salt = b"S" * 16
    expected = hashlib.pbkdf2_hmac("sha512", passphrase, salt, 256000, dklen=32)
    assert derive_db_key_from_passphrase(passphrase, salt) == expected
    assert derive_db_key_from_passphrase(passphrase.hex(), salt) == expected

    with pytest.raises(ValueError):
        derive_db_key_from_passphrase(passphrase, b"short_salt")
    with pytest.raises(ValueError):
        derive_db_key_from_passphrase(b"short_pp", salt)


def test_derive_all_db_keys_from_passphrase_nested_and_wrong_passphrase(
    synthetic_passphrase_storage,
    tmp_path: Path,
    caplog,
):
    _account_dir, db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage

    with caplog.at_level("DEBUG"):
        derived = derive_all_db_keys_from_passphrase(f"0x{passphrase.hex()}", db_dir)

    assert set(derived.keys()) == set(expected_keys.keys())
    for rel, exp_key in expected_keys.items():
        assert derived[rel] == {"enc_key": exp_key.hex()}
        out_plain = tmp_path / "dec" / rel
        assert decrypt_database(db_dir / rel, out_plain, derived[rel]["enc_key"]) is True
        conn = sqlite3.connect(out_plain)
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        conn.close()

    # Symlinks, plaintext SQLite, and sidecars must not appear
    collected = _collect_real_db_pages(db_dir)
    assert set(collected.keys()) == set(expected_keys.keys())
    assert "plain/unencrypted.db" not in collected
    assert "plain/unencrypted.db" not in derived
    assert "symlinked.db" not in derived
    assert "linked_dir/extra.db" not in derived
    assert "kv/settings.kvdb" not in derived
    assert "kv/partial.db" not in derived

    # Wrong passphrase must reject all shards
    wrong_pp = bytes([b ^ 0xFF for b in passphrase])
    assert derive_all_db_keys_from_passphrase(wrong_pp, db_dir) == {}

    # Never log passphrase or derived keys
    assert passphrase.hex() not in caplog.text
    for exp_key in expected_keys.values():
        assert exp_key.hex() not in caplog.text


# ---------------------------------------------------------------------------
# 2. Cross-tool BYOK discovery & import
# ---------------------------------------------------------------------------


def test_discover_external_key_sources_presence_and_zero_leaks(tmp_path: Path):
    fake_home = tmp_path / "home"
    fake_home.mkdir()

    # Empty home -> all 4 locations reported with exists=False
    empty_sources = discover_external_key_sources(home=fake_home)
    assert len(empty_sources) == 4
    assert {s["source_format"] for s in empty_sources} == {
        "wxkey",
        "wechat-cli",
        "wcdb-key-tool",
        "greenbubbles",
    }
    assert all(s["exists"] is False for s in empty_sources)

    secret_pp = ("ab" * 32)
    secret_key = ("cd" * 32)
    secret_salt = ("ef" * 16)

    wxkey_file = fake_home / ".config" / "wxcli" / "config.json"
    wxkey_file.parent.mkdir(parents=True)
    wxkey_file.write_text(json.dumps({"keys": {secret_salt: secret_key}}), encoding="utf-8")

    wcli_file = fake_home / ".wechat-cli" / "all_keys.json"
    wcli_file.parent.mkdir(parents=True)
    wcli_file.write_text(
        json.dumps({"contact/contact.db": {"enc_key": secret_key}}),
        encoding="utf-8",
    )

    wcdb_file = fake_home / ".wcdb-key-tool" / "wechat-passphrase.json"
    wcdb_file.parent.mkdir(parents=True)
    wcdb_file.write_text(json.dumps({"passphrase": secret_pp}), encoding="utf-8")

    gb_file = fake_home / ".greenbubbles-acquire" / "passphrase.txt"
    gb_file.parent.mkdir(parents=True)
    gb_file.write_text(f"{secret_pp}\n", encoding="utf-8")

    sources = discover_external_key_sources(home=fake_home)
    assert len(sources) == 4
    assert all(s["exists"] is True and s["valid_format"] is True for s in sources)
    serialized = json.dumps(sources)
    assert secret_pp not in serialized
    assert secret_key not in serialized
    assert secret_salt not in serialized

    # Symlinked source file must not be treated as present
    gb_file.unlink()
    outside_txt = tmp_path / "outside.txt"
    outside_txt.write_text(f"{secret_pp}\n", encoding="utf-8")
    gb_file.symlink_to(outside_txt)
    sym_sources = discover_external_key_sources(home=fake_home)
    gb_meta = next(s for s in sym_sources if s["source_format"] == "greenbubbles")
    assert gb_meta["exists"] is False

    # Corrupt binary/non-UTF-8 file and empty/non-key JSON must be handled gracefully
    gb_file.unlink()
    gb_file.write_bytes(b"\xff\xfe\x00\x80\x99")
    wcli_file.write_text(json.dumps({"not_a_db": "not_a_key"}), encoding="utf-8")
    wxkey_file.write_text(json.dumps({secret_salt: secret_key}), encoding="utf-8")  # flat wxkey
    bad_sources = discover_external_key_sources(home=fake_home)
    bad_by_fmt = {s["source_format"]: s for s in bad_sources}
    assert bad_by_fmt["greenbubbles"]["exists"] is True
    assert bad_by_fmt["greenbubbles"]["valid_format"] is False
    assert bad_by_fmt["greenbubbles"]["entry_count"] == 0
    assert bad_by_fmt["wechat-cli"]["valid_format"] is False
    assert bad_by_fmt["wechat-cli"]["entry_count"] == 0
    assert bad_by_fmt["wxkey"]["valid_format"] is True
    assert bad_by_fmt["wxkey"]["entry_count"] == 1


def test_import_external_keys_all_formats_and_protections(
    synthetic_passphrase_storage,
    tmp_path: Path,
    caplog,
):
    _account_dir, db_dir, passphrase, expected_keys, salts = synthetic_passphrase_storage
    bad_key = ("99" * 32)

    # 1. wxkey (~/.config/wxcli/config.json)
    wxkey_src = tmp_path / "wxcli" / "config.json"
    wxkey_src.parent.mkdir(parents=True)
    wxkey_src.write_text(
        json.dumps(
            {
                "keys": {
                    salts["contact/contact.db"].hex(): expected_keys["contact/contact.db"].hex(),
                    salts["session/session.db"].hex(): expected_keys["session/session.db"].hex(),
                    "00" * 16: bad_key,  # unknown salt -> skipped
                    salts["message/message_0.db"].hex(): bad_key,  # wrong key -> skipped
                }
            }
        ),
        encoding="utf-8",
    )
    out_wxkey = tmp_path / "out" / "wxkey_keys.json"
    with caplog.at_level("DEBUG"):
        res_wxkey = import_external_keys(wxkey_src, db_dir, out_wxkey)
    assert res_wxkey == {
        "source_format": "wxkey",
        "imported_count": 2,
        "derived_count": 0,
        "verified_dbs": ["contact/contact.db", "session/session.db"],
        "skipped_count": 2,
    }
    if sys.platform != "win32":
        assert out_wxkey.stat().st_mode & 0o777 == 0o600
    assert json.loads(out_wxkey.read_text(encoding="utf-8")) == {
        "contact/contact.db": {"enc_key": expected_keys["contact/contact.db"].hex()},
        "session/session.db": {"enc_key": expected_keys["session/session.db"].hex()},
    }

    # 2. wechat-cli (~/.wechat-cli/all_keys.json)
    wcli_src = tmp_path / ".wechat-cli" / "all_keys.json"
    wcli_src.parent.mkdir(parents=True)
    wcli_src.write_text(
        json.dumps(
            {
                "_image_aes_key": "0123456789abcdef",  # metadata ignored cleanly
                "message/message_0.db": {"enc_key": expected_keys["message/message_0.db"].hex()},
                "message/nested/message_1.db": expected_keys["message/nested/message_1.db"].hex(),
                "contact/contact.db": bad_key,  # invalid HMAC -> rejected
                "missing/other.db": expected_keys["contact/contact.db"].hex(),  # missing DB -> rejected
            }
        ),
        encoding="utf-8",
    )
    res_wcli = import_external_keys(wcli_src, db_dir, out_wxkey)
    assert res_wcli == {
        "source_format": "wechat-cli",
        "imported_count": 2,
        "derived_count": 0,
        "verified_dbs": ["message/message_0.db", "message/nested/message_1.db"],
        "skipped_count": 2,
    }
    merged = json.loads(out_wxkey.read_text(encoding="utf-8"))
    assert set(merged.keys()) == set(expected_keys.keys())

    # 3. wcdb-key-tool (wechat-passphrase.json -> offline PBKDF2 derivation)
    wcdb_src = tmp_path / "wechat-passphrase.json"
    wcdb_src.write_text(json.dumps({"passphrase": f"0x{passphrase.hex()}"}), encoding="utf-8")
    out_wcdb = tmp_path / "out" / "wcdb_keys.json"
    res_wcdb = import_external_keys(wcdb_src, db_dir, out_wcdb)
    assert res_wcdb == {
        "source_format": "wcdb-key-tool",
        "imported_count": 0,
        "derived_count": 4,
        "verified_dbs": sorted(expected_keys.keys()),
        "skipped_count": 0,
    }
    if sys.platform != "win32":
        assert out_wcdb.stat().st_mode & 0o777 == 0o600

    # 4. greenbubbles (passphrase.txt -> offline PBKDF2 derivation)
    gb_src = tmp_path / "passphrase.txt"
    gb_src.write_text(f"# greenbubbles key\n{passphrase.hex()}\n", encoding="utf-8")
    out_gb = tmp_path / "out" / "gb_keys.json"
    res_gb = import_external_keys(gb_src, db_dir, out_gb)
    assert res_gb == {
        "source_format": "greenbubbles",
        "imported_count": 0,
        "derived_count": 4,
        "verified_dbs": sorted(expected_keys.keys()),
        "skipped_count": 0,
    }
    if sys.platform != "win32":
        assert out_gb.stat().st_mode & 0o777 == 0o600

    # 5. Native keys.json format directly (preserves existing _image_aes_key on merge)
    native_src = tmp_path / "keys.json"
    native_src.write_text(
        json.dumps({"contact/contact.db": {"enc_key": expected_keys["contact/contact.db"].hex()}}),
        encoding="utf-8",
    )
    existing_target = tmp_path / "existing_keys.json"
    existing_target.write_text(json.dumps({"_image_aes_key": "0011223344556677"}), encoding="utf-8")
    res_native = import_external_keys(native_src, db_dir, existing_target)
    assert res_native["source_format"] == "keys.json"
    assert res_native["imported_count"] == 1
    merged_native = json.loads(existing_target.read_text(encoding="utf-8"))
    assert merged_native["_image_aes_key"] == "0011223344556677"
    assert merged_native["contact/contact.db"]["enc_key"] == expected_keys["contact/contact.db"].hex()

    # 6. Corrupt target keys.json protection (must raise ValueError and never clobber)
    corrupt_target = tmp_path / "corrupt_keys.json"
    corrupt_target.write_text("{corrupt: json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        import_external_keys(wcdb_src, db_dir, corrupt_target)
    assert corrupt_target.read_text(encoding="utf-8") == "{corrupt: json"

    # 7. Wrong passphrase / multi-account / secondary "key" / binary / symlink checks
    wrong_pp = bytes([b ^ 0xFF for b in passphrase])
    wrong_wcdb = tmp_path / "wrong-passphrase.json"
    wrong_wcdb.write_text(
        json.dumps({"accounts": {"wxid_mock_alice": {"passphrase": wrong_pp.hex()}}}),
        encoding="utf-8",
    )
    wrong_out = tmp_path / "out" / "should_not_exist.json"
    res_wrong = import_external_keys(wrong_wcdb, db_dir, wrong_out)
    assert res_wrong["source_format"] == "wcdb-key-tool"
    assert res_wrong["derived_count"] == 0
    assert res_wrong["verified_dbs"] == []
    assert res_wrong["skipped_count"] == 4
    assert not wrong_out.exists()

    # Multi-account accounts JSON auto-detected regardless of filename + invalid secondary "key" tolerated
    multi_accounts_file = tmp_path / "custom_multi.json"
    multi_accounts_file.write_text(
        json.dumps(
            {
                "accounts": {
                    "wxid_mock_bob": {"passphrase": wrong_pp.hex()},
                    "wxid_mock_alice": {"passphrase": passphrase.hex(), "key": "optional-note"},
                }
            }
        ),
        encoding="utf-8",
    )
    res_multi = import_external_keys(multi_accounts_file, db_dir)
    assert res_multi["source_format"] == "wcdb-key-tool"
    assert res_multi["derived_count"] == 4

    # Flat multi-account dict collects ALL accounts without stopping after the first
    flat_multi_file = tmp_path / "wechat-passphrase-flat.json"
    flat_multi_file.write_text(
        json.dumps({"wxid_mock_bob": wrong_pp.hex(), "wxid_mock_alice": passphrase.hex()}),
        encoding="utf-8",
    )
    res_flat_multi = import_external_keys(flat_multi_file, db_dir)
    assert res_flat_multi["source_format"] == "wcdb-key-tool"
    assert res_flat_multi["derived_count"] == 4

    # Non-UTF-8 binary source raises ValueError cleanly
    binary_src = tmp_path / "binary_passphrase.txt"
    binary_src.write_bytes(b"\xff\xfe\x00\x80")
    with pytest.raises(ValueError, match="UTF-8"):
        import_external_keys(binary_src, db_dir)

    symlink_src = tmp_path / "symlink_passphrase.json"
    symlink_src.symlink_to(wcdb_src)
    with pytest.raises(ValueError, match="symlink"):
        import_external_keys(symlink_src, db_dir)

    # 8. Zero secret leaks in any returned dict or logs
    all_returned = json.dumps(
        [res_wxkey, res_wcli, res_wcdb, res_gb, res_native, res_wrong, res_multi, res_flat_multi]
    )
    assert passphrase.hex() not in all_returned
    assert passphrase.hex() not in caplog.text
    for exp_key in expected_keys.values():
        assert exp_key.hex() not in all_returned
        assert exp_key.hex() not in caplog.text


# ---------------------------------------------------------------------------
# 3. ShadowWeChatBootstrap & LLDB register extractors
# ---------------------------------------------------------------------------


def test_shadow_prepare_home_skips_heavy_dirs_and_symlinks(
    synthetic_passphrase_storage,
    tmp_path: Path,
):
    account_dir, _db_dir, _pp, _keys, _salts = synthetic_passphrase_storage

    # Populate heavy/transient dirs and symlinks inside account_dir
    for skip_name in SHADOW_SKIP_DIRS:
        skip_d = account_dir / skip_name
        skip_d.mkdir(parents=True, exist_ok=True)
        (skip_d / "heavy.bin").write_bytes(b"X" * 128)
    nested_temp = account_dir / "db_storage" / "temp"
    nested_temp.mkdir(parents=True, exist_ok=True)
    (nested_temp / "scratch.dat").write_bytes(b"Y" * 64)

    secret_outside = tmp_path / "outside_secret.txt"
    secret_outside.write_text("do_not_copy", encoding="utf-8")
    (account_dir / "evil_link").symlink_to(secret_outside)
    linked_sub = tmp_path / "outside_subdir"
    linked_sub.mkdir()
    (linked_sub / "x.txt").write_text("nope", encoding="utf-8")
    (account_dir / "evil_dir_link").symlink_to(linked_sub)

    all_users_dir = account_dir.parent / "all_users"
    all_users_dir.mkdir(parents=True, exist_ok=True)
    (all_users_dir / "config.data").write_bytes(b"cfg")

    work_root = tmp_path / "work"
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)
    shadow_home = work_root / "shadow-home"

    prepared = bootstrap.prepare_shadow_home(account_dir, shadow_home)
    assert prepared == shadow_home
    if sys.platform != "win32":
        assert shadow_home.stat().st_mode & 0o777 == 0o700

    cloned_account = (
        shadow_home
        / "Library"
        / "Containers"
        / "com.tencent.xinWeChat"
        / "Data"
        / "Documents"
        / "xwechat_files"
        / "wxid_mock_alice"
    )
    assert (cloned_account / "db_storage" / "contact" / "contact.db").is_file()
    assert (cloned_account / "db_storage" / "message" / "nested" / "message_1.db").is_file()
    assert (cloned_account.parent / "all_users" / "config.data").is_file()

    # Heavy dirs and symlinks must be skipped
    for skip_name in SHADOW_SKIP_DIRS:
        assert not (cloned_account / skip_name).exists()
    assert not (cloned_account / "db_storage" / "temp").exists()
    assert not (cloned_account / "evil_link").exists()
    assert not (cloned_account / "evil_dir_link").exists()
    assert not (cloned_account / "db_storage" / "symlinked.db").exists()

    # Cleanup removes shadow_home safely
    assert bootstrap.cleanup_shadow_home(shadow_home, parent_boundary=work_root) is True
    assert not shadow_home.exists()
    assert bootstrap.cleanup_shadow_home(shadow_home, parent_boundary=work_root) is False


def test_shadow_prepare_home_fallback_copy_when_apfs_clone_fails(
    synthetic_passphrase_storage,
    tmp_path: Path,
):
    account_dir, _db_dir, _pp, _keys, _salts = synthetic_passphrase_storage
    work_root = tmp_path / "work"
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)
    shadow_home = work_root / "shadow-home"

    with patch(
        "chatvault_mcp.crypto.passphrase_keys.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "cp"),
    ):
        bootstrap.prepare_shadow_home(account_dir, shadow_home)

    cloned_contact = (
        shadow_home
        / "Library"
        / "Containers"
        / "com.tencent.xinWeChat"
        / "Data"
        / "Documents"
        / "xwechat_files"
        / "wxid_mock_alice"
        / "db_storage"
        / "contact"
        / "contact.db"
    )
    assert cloned_contact.is_file()


def test_shadow_cleanup_and_app_safety_boundaries(tmp_path: Path):
    default_bootstrap = ShadowWeChatBootstrap()
    assert default_bootstrap.shadow_app_path.parts[-3:] == (
        "chatvault-mcp",
        "shadow-app",
        "WeChat.app",
    )
    assert default_bootstrap.shadow_home_path.parts[-2:] == ("chatvault-mcp", "shadow-home")

    work_root = tmp_path / "work"
    work_root.mkdir()
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)

    # Boundary checks in cleanup_shadow_home
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(ValueError):
        bootstrap.cleanup_shadow_home(outside, parent_boundary=work_root)
    assert outside.is_dir()

    with pytest.raises(ValueError):
        bootstrap.cleanup_shadow_home(work_root)
    with pytest.raises(ValueError):
        bootstrap.cleanup_shadow_home(Path.home())
    with pytest.raises(ValueError):
        bootstrap.cleanup_shadow_home(work_root / "sub" / ".." / "outside")

    link_path = work_root / "link_home"
    link_path.symlink_to(outside)
    with pytest.raises(ValueError):
        bootstrap.cleanup_shadow_home(link_path)
    assert outside.is_dir()

    # Refuses protected destinations, missing Info.plist, wrong bundle ID, or symlink source
    source_app = _make_synthetic_wechat_app(tmp_path / "SourceWeChat.app")

    for bad_dest in (
        source_app,
        source_app.parent,
        Path("/Applications/WeChat.app"),
        Path("/Applications"),
        Path.home(),
        work_root,
    ):
        with pytest.raises(ValueError):
            bootstrap.prepare_shadow_app(source_app=source_app, dest_app=bad_dest)

    bad_bundle = tmp_path / "NotWeChat.app"
    _make_synthetic_wechat_app(bad_bundle, bundle_id="com.apple.TextEdit")
    with pytest.raises(ValueError, match="CFBundleIdentifier"):
        bootstrap.prepare_shadow_app(
            source_app=bad_bundle,
            dest_app=work_root / "shadow-app" / "NotWeChat.app",
        )

    missing_plist_app = tmp_path / "NoPlist.app"
    (missing_plist_app / "Contents" / "MacOS").mkdir(parents=True)
    with pytest.raises(ValueError, match="Info.plist"):
        bootstrap.prepare_shadow_app(
            source_app=missing_plist_app,
            dest_app=work_root / "shadow-app" / "NoPlist.app",
        )

    symlink_source = tmp_path / "LinkWeChat.app"
    symlink_source.symlink_to(source_app)
    with pytest.raises(ValueError, match="symlink"):
        bootstrap.prepare_shadow_app(
            source_app=symlink_source,
            dest_app=work_root / "shadow-app" / "LinkOut.app",
        )

    dest_app = work_root / "shadow-app" / "WeChat.app"
    with patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        bootstrap.prepare_shadow_app(source_app=source_app, dest_app=dest_app)
    cmds = [call.args[0] for call in mock_run.call_args_list]
    assert cmds[0][:4] == ["ditto", "--noqtn", "--", str(source_app)]
    assert cmds[1] == ["xattr", "-dr", "com.apple.quarantine", str(dest_app)]
    assert cmds[2][:4] == ["codesign", "--force", "--deep", "--sign"]

    # Cache hit requires BOTH codesign -v == 0 AND codesign -dv showing Signature=adhoc without Tencent TeamID/runtime
    _make_synthetic_wechat_app(dest_app)
    with patch(
        "chatvault_mcp.crypto.passphrase_keys.subprocess.run",
        side_effect=[
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(
                returncode=0,
                stdout="",
                stderr="Signature=adhoc\nFormat=app bundle\n",
            ),
        ],
    ) as mock_verify_ok:
        assert bootstrap.prepare_shadow_app(source_app=source_app, dest_app=dest_app) == dest_app
    assert [c.args[0] for c in mock_verify_ok.call_args_list] == [
        ["codesign", "-v", str(dest_app)],
        ["codesign", "-dv", str(dest_app)],
    ]

    # Tencent-signed un-resigned leftover passes `codesign -v` yet MUST trigger rebuild
    with patch(
        "chatvault_mcp.crypto.passphrase_keys.subprocess.run",
        side_effect=[
            MagicMock(returncode=0, stdout="", stderr=""),  # codesign -v
            MagicMock(
                returncode=0,
                stdout="",
                stderr="TeamIdentifier=5A4RE8SF68\nflags=0x10000(runtime)\n",
            ),  # codesign -dv rejects Tencent/runtime copy
            MagicMock(returncode=0),  # ditto
            MagicMock(returncode=0),  # xattr
            MagicMock(returncode=0),  # codesign --force --deep --sign -
        ],
    ) as mock_tencent_rebuild:
        bootstrap.prepare_shadow_app(source_app=source_app, dest_app=dest_app)
    assert mock_tencent_rebuild.call_count == 5

    _make_synthetic_wechat_app(dest_app)
    with patch(
        "chatvault_mcp.crypto.passphrase_keys.subprocess.run",
        side_effect=[
            MagicMock(returncode=1),  # codesign -v failed
            MagicMock(returncode=0),  # ditto
            MagicMock(returncode=0),  # xattr
            MagicMock(returncode=0),  # codesign --sign -
        ],
    ) as mock_rebuild:
        bootstrap.prepare_shadow_app(source_app=source_app, dest_app=dest_app)
    assert mock_rebuild.call_count == 4


@pytest.mark.skipif(
    sys.platform != "darwin"
    or not hasattr(os, "chflags")
    or not hasattr(stat, "UF_IMMUTABLE"),
    reason="BSD UF_IMMUTABLE flags are macOS-only",
)
def test_prepare_shadow_app_clears_immutable_flags_and_preserves_source(tmp_path: Path):
    work_root = tmp_path / "work"
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)

    source_app = _make_synthetic_wechat_app(tmp_path / "SourceWeChat.app")
    src_bin = source_app / "Contents" / "MacOS" / "WeChat"
    src_helper_dir = source_app / "Contents" / "MacOS" / "WeChatAppEx.app" / "Contents"
    src_helper_dir.mkdir(parents=True, exist_ok=True)
    src_helper = src_helper_dir / "WeChatAppEx"
    src_helper.write_bytes(b"\xfe\xed\xfa\xcf")

    canary = tmp_path / "external_canary.txt"
    canary.write_text("keep-immutable", encoding="utf-8")
    (source_app / "Contents" / "Frameworks").mkdir(exist_ok=True)
    (source_app / "Contents" / "Frameworks" / "ExternalLink").symlink_to(canary)

    dest_app = _make_synthetic_wechat_app(work_root / "shadow-app" / "WeChat.app")
    stale_dir = dest_app / "Contents" / "MacOS"
    stale_bin = stale_dir / "WeChat"

    uf_immutable = stat.UF_IMMUTABLE
    try:
        os.chflags(canary, os.lstat(canary).st_flags | uf_immutable)
        for p in (src_bin, src_helper, src_helper_dir):
            os.chflags(p, os.lstat(p).st_flags | uf_immutable)
        for p in (stale_bin, stale_dir):
            os.chflags(p, os.lstat(p).st_flags | uf_immutable)

        saw_clean_before_codesign = []

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "codesign" and "-v" in cmd:
                return MagicMock(returncode=1)
            if cmd[0] == "ditto":
                src, dst = Path(cmd[3]), Path(cmd[4])
                shutil.copytree(src, dst, symlinks=True)
                for p in (
                    dst / "Contents" / "MacOS" / "WeChat",
                    dst / "Contents" / "MacOS" / "WeChatAppEx.app" / "Contents" / "WeChatAppEx",
                    dst / "Contents" / "MacOS" / "WeChatAppEx.app" / "Contents",
                ):
                    os.chflags(p, os.lstat(p).st_flags | uf_immutable)
                return MagicMock(returncode=0)
            if cmd[0] == "codesign" and "--sign" in cmd:
                dst = Path(cmd[-1])
                still_locked = [
                    p
                    for p in dst.rglob("*")
                    if not p.is_symlink() and (os.lstat(p).st_flags & uf_immutable)
                ]
                saw_clean_before_codesign.append(still_locked)
                return MagicMock(returncode=0)
            return MagicMock(returncode=0)

        with patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=fake_run):
            out = bootstrap.prepare_shadow_app(
                source_app=source_app,
                dest_app=dest_app,
                force_rebuild=True,
            )

        assert out == dest_app
        assert saw_clean_before_codesign == [[]]
        assert bool(os.lstat(src_bin).st_flags & uf_immutable)
        assert bool(os.lstat(canary).st_flags & uf_immutable)
    finally:
        _clear_immutable_flags(canary)
        _clear_immutable_flags(source_app)
        _clear_immutable_flags(dest_app)


def test_prepare_shadow_app_called_process_error_redacts_stderr_and_cleans_dest(tmp_path: Path):
    work_root = tmp_path / "work"
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)
    source_app = _make_synthetic_wechat_app(tmp_path / "SourceWeChat.app")
    dest_app = work_root / "shadow-app" / "WeChat.app"
    fake_owner_path = "/" + "Users" + "/fake_owner/WeChat.app"

    def fake_run(cmd, **_kwargs):
        if cmd[0] == "ditto":
            dst = Path(cmd[4])
            (dst / "Contents").mkdir(parents=True, exist_ok=True)
            marker = dst / "Contents" / "marker"
            marker.write_text("x", encoding="utf-8")
            uf_immutable = getattr(stat, "UF_IMMUTABLE", 0)
            if sys.platform == "darwin" and hasattr(os, "chflags") and uf_immutable:
                os.chflags(marker, os.lstat(marker).st_flags | uf_immutable)
            return MagicMock(returncode=0)
        if cmd[0] == "xattr":
            return MagicMock(returncode=0)
        raise subprocess.CalledProcessError(
            1,
            cmd,
            stderr=f"{fake_owner_path}: Operation not permitted\nsecond line ignored",
        )

    with patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=fake_run):
        with pytest.raises(RuntimeError) as exc_info:
            bootstrap.prepare_shadow_app(source_app=source_app, dest_app=dest_app)

    msg = str(exc_info.value)
    assert "Operation not permitted" in msg
    assert "fake_owner" not in msg
    assert "/Users/[USER]/WeChat.app" in msg
    assert "second line ignored" not in msg
    assert not dest_app.exists()


def test_shadow_capture_derives_missing_shards_and_cleans_up_in_finally(
    synthetic_passphrase_storage,
    tmp_path: Path,
):
    account_dir, _db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage
    work_root = tmp_path / "work"
    bootstrap = ShadowWeChatBootstrap(work_root=work_root)
    shadow_app = _make_synthetic_wechat_app(work_root / "shadow-app" / "WeChat.app")
    shadow_home = work_root / "shadow-home"
    output_keys = tmp_path / "private" / "keys.json"

    captured_cmds = []

    def fake_lldb_run(cmd, **_kwargs):
        captured_cmds.append(cmd)
        # Verify generated hook script compiles and covers all 4 CommonCrypto hooks
        import_arg = next(a for a in cmd if a.startswith("command script import "))
        script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
        source_code = script_path.read_text(encoding="utf-8")
        compile(source_code, str(script_path), "exec")
        assert "bp_pbkdf_callback" in source_code
        assert "bp_crypt_callback" in source_code
        assert "bp_mode_callback" in source_code

        # Simulate LLDB capturing only the 32-byte passphrase when 1 shard opens
        capture_line = next(
            ln for ln in source_code.splitlines() if ln.startswith("output_path = Path(")
        )
        staged_path = Path(json.loads(capture_line.removeprefix("output_path = Path(")[:-1]))
        staged_path.write_text(
            json.dumps({"passphrase_hex": passphrase.hex(), "keys": {}}),
            encoding="utf-8",
        )
        return MagicMock(returncode=0)

    # Patch subprocess.run selectively: let cp -cR run normally, intercept lldb
    real_run = subprocess.run

    def selective_run(cmd, **kwargs):
        if cmd and cmd[0] == "lldb":
            return fake_lldb_run(cmd, **kwargs)
        return real_run(cmd, **kwargs)

    with (
        patch.object(bootstrap, "prepare_shadow_app", return_value=shadow_app),
        patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=selective_run),
    ):
        result = bootstrap.run_shadow_passphrase_capture(
            account_dir,
            output_keys_file=output_keys,
            shadow_home=shadow_home,
        )

    assert not shadow_home.exists()
    assert result["passphrase_captured"] is True
    assert result["derived_count"] == 4
    assert result["skipped_count"] == 0
    assert result["verified_dbs"] == sorted(expected_keys.keys())
    assert passphrase.hex() not in json.dumps(result)

    saved = json.loads(output_keys.read_text(encoding="utf-8"))
    if sys.platform != "win32":
        assert output_keys.stat().st_mode & 0o777 == 0o600
    assert saved == {rel: {"enc_key": k.hex()} for rel, k in expected_keys.items()}

    assert "--batch" in captured_cmds[0]
    assert "--no-lldbinit" in captured_cmds[0]
    assert "breakpoint set -n CCKeyDerivationPBKDF" in captured_cmds[0]
    assert "breakpoint command add -F lldb_shadow_hook.bp_pbkdf_callback" in captured_cmds[0]
    assert "breakpoint set -n CCCrypt" in captured_cmds[0]
    assert "breakpoint command add -F lldb_shadow_hook.bp_crypt_callback" in captured_cmds[0]
    assert "breakpoint set -n CCCryptorCreate" in captured_cmds[0]
    assert "breakpoint set -n CCCryptorCreateWithMode" in captured_cmds[0]
    assert "breakpoint command add -F lldb_shadow_hook.bp_mode_callback" in captured_cmds[0]

    # When pid is supplied, attach without cloning WeChat.app or account_dir
    with (
        patch.object(bootstrap, "prepare_shadow_app", side_effect=AssertionError("should not clone app")),
        patch.object(bootstrap, "prepare_shadow_home", side_effect=AssertionError("should not clone home")),
        patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=selective_run),
    ):
        pid_res = bootstrap.run_shadow_passphrase_capture(
            account_dir,
            output_keys_file=None,
            pid=4321,
        )
    assert pid_res["passphrase_captured"] is True
    assert "-p" in captured_cmds[-1]

    # TimeoutExpired terminates orphaned shadow children and cleans shadow_home
    def timeout_lldb(cmd, **kwargs):
        if cmd and cmd[0] == "lldb":
            raise subprocess.TimeoutExpired(cmd, 1)
        return real_run(cmd, **kwargs)

    with (
        patch.object(bootstrap, "prepare_shadow_app", return_value=shadow_app),
        patch.object(bootstrap, "_terminate_shadow_children") as mock_term,
        patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=timeout_lldb),
    ):
        timeout_res = bootstrap.run_shadow_passphrase_capture(
            account_dir,
            shadow_home=shadow_home,
            timeout_seconds=1,
        )
    assert timeout_res["derived_count"] == 0
    assert not shadow_home.exists()
    mock_term.assert_called_once()

    # Per-DB key fallback (no passphrase captured, e.g. CCCryptorCreateWithMode only)
    per_db_out = tmp_path / "private" / "per_db_keys.json"
    with (
        patch.object(bootstrap, "prepare_shadow_app", return_value=shadow_app),
        patch.object(
            bootstrap,
            "_capture_shadow_lldb",
            return_value={
                "passphrase": None,
                "keys": {
                    "contact/contact.db": expected_keys["contact/contact.db"].hex(),
                    "session/session.db": "00" * 32,  # invalid HMAC rejected
                },
            },
        ),
    ):
        per_db_res = bootstrap.run_shadow_passphrase_capture(
            account_dir,
            output_keys_file=per_db_out,
            shadow_home=shadow_home,
        )
    assert not shadow_home.exists()
    assert per_db_res == {
        "passphrase_captured": False,
        "captured_count": 1,
        "derived_count": 0,
        "verified_dbs": ["contact/contact.db"],
        "skipped_count": 3,
    }
    if sys.platform != "win32":
        assert per_db_out.stat().st_mode & 0o777 == 0o600

    # Even when LLDB raises, shadow_home must be cleaned up unconditionally in finally
    with (
        patch.object(bootstrap, "prepare_shadow_app", return_value=shadow_app),
        patch.object(bootstrap, "_capture_shadow_lldb", side_effect=RuntimeError("lldb boom")),
    ):
        with pytest.raises(RuntimeError, match="lldb boom"):
            bootstrap.run_shadow_passphrase_capture(
                account_dir,
                output_keys_file=output_keys,
                shadow_home=shadow_home,
            )
    assert not shadow_home.exists()


def _make_reg(val: int, valid: bool = True):
    reg = MagicMock()
    reg.IsValid.return_value = valid
    reg.GetValueAsUnsigned.return_value = val
    return reg


def test_lldb_mode_and_pbkdf_register_extractors(synthetic_passphrase_storage):
    _account_dir, db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage

    # 1. get_mode_key_registers ARM64 (x5, x6)
    arm_mode_regs = {"x5": _make_reg(0x11000000), "x6": _make_reg(32)}
    arm_mode_frame = MagicMock()
    arm_mode_frame.FindRegister.side_effect = lambda n: arm_mode_regs.get(n)
    assert get_mode_key_registers(arm_mode_frame) == (0x11000000, 32)

    # 2. get_mode_key_registers x86_64 (r9 + stack [rsp+8], plus fallback 32)
    x86_stack_regs = {"r9": _make_reg(0x22000000), "rsp": _make_reg(0x7FFF0000)}
    x86_stack_frame = MagicMock()
    x86_stack_frame.FindRegister.side_effect = lambda n: x86_stack_regs.get(n)
    x86_stack_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.return_value = (
        struct.pack("<Q", 16)
    )
    assert get_mode_key_registers(x86_stack_frame) == (0x22000000, 16)

    x86_fallback_regs = {"r9": _make_reg(0x33000000)}
    x86_fallback_frame = MagicMock()
    x86_fallback_frame.FindRegister.side_effect = lambda n: x86_fallback_regs.get(n)
    assert get_mode_key_registers(x86_fallback_frame) == (0x33000000, 32)

    empty_frame = MagicMock()
    empty_frame.FindRegister.return_value = None
    assert get_mode_key_registers(empty_frame) == (None, None)

    # 3. get_pbkdf_passphrase_registers ARM64 (x1..x4) and x86_64 (rsi, rdx, rcx, r8)
    arm_pbkdf_regs = {
        "x1": _make_reg(0x40001000),
        "x2": _make_reg(32),
        "x3": _make_reg(0x40002000),
        "x4": _make_reg(16),
    }
    arm_pbkdf_frame = MagicMock()
    arm_pbkdf_frame.FindRegister.side_effect = lambda n: arm_pbkdf_regs.get(n)
    assert get_pbkdf_passphrase_registers(arm_pbkdf_frame) == (0x40001000, 32, 0x40002000, 16)

    x86_pbkdf_regs = {
        "rsi": _make_reg(0x50001000),
        "rdx": _make_reg(32),
        "rcx": _make_reg(0x50002000),
        "r8": _make_reg(16),
    }
    x86_pbkdf_frame = MagicMock()
    x86_pbkdf_frame.FindRegister.side_effect = lambda n: x86_pbkdf_regs.get(n)
    assert get_pbkdf_passphrase_registers(x86_pbkdf_frame) == (0x50001000, 32, 0x50002000, 16)
    assert get_pbkdf_passphrase_registers(empty_frame) == (None, None, None, None)

    # 4. grab_mode_key_from_frame end-to-end with mocked lldb module
    contact_key = expected_keys["contact/contact.db"]
    contact_p1 = (db_dir / "contact" / "contact.db").read_bytes()[:PAGE_SZ]
    arm_mode_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.return_value = (
        contact_key
    )
    fake_lldb = SimpleNamespace(SBError=lambda: SimpleNamespace(Success=lambda: True))
    state = {"target_dbs": {"contact/contact.db": contact_p1}}
    with patch.dict(sys.modules, {"lldb": fake_lldb}):
        assert grab_mode_key_from_frame(arm_mode_frame, state) is True
    assert state["discovered"] == {"contact/contact.db": contact_key.hex()}
    assert state["complete"] is True

    # 5. _capture_lldb_keys registers CCCryptorCreateWithMode alongside CCCrypt & CCCryptorCreate
    captured_lldb_script = []

    def inspect_lldb_run(cmd, **_kwargs):
        import_arg = next(a for a in cmd if a.startswith("command script import "))
        script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
        script_text = script_path.read_text(encoding="utf-8")
        compile(script_text, str(script_path), "exec")
        captured_lldb_script.append((script_path.stem, script_text))
        return MagicMock(returncode=0)

    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=inspect_lldb_run) as mock_lldb_run:
        _capture_lldb_keys(1234, db_dir, {"contact/contact.db": contact_p1}, db_dir / "out.json", 10)
    cmd = mock_lldb_run.call_args.args[0]
    mod_stem, script_text = captured_lldb_script[0]
    assert "--batch" in cmd
    assert "--no-lldbinit" in cmd
    assert "process handle SIGPIPE SIGUSR1 SIGUSR2 SIGALRM SIGCHLD -p true -s false -n false" in cmd
    assert "breakpoint set -n CCKeyDerivationPBKDF" in cmd
    assert f"breakpoint command add -F {mod_stem}.bp_pbkdf_callback" in cmd
    assert "breakpoint set -n CCCrypt" in cmd
    assert f"breakpoint command add -F {mod_stem}.bp_callback" in cmd
    assert "breakpoint set -n CCCryptorCreate" in cmd
    assert "breakpoint set -n CCCryptorCreateWithMode" in cmd
    assert f"breakpoint command add -F {mod_stem}.bp_mode_callback" in cmd
    assert f"script {mod_stem}.run_until(10.0)" in cmd
    assert "process detach" in cmd
    assert "bp_mode_callback" in script_text
    assert "bp_pbkdf_callback" in script_text

    # 6. Executing compiled _capture_lldb_keys script derives ALL shards from CCKeyDerivationPBKDF
    salt_contact = _salts["contact/contact.db"]
    staged_multi = _account_dir / "staged_multi.json"
    all_targets = lldb_keys.collect_target_databases(db_dir)
    # Create a plaintext SQLite DB & -journal in db_dir to verify collect_target_databases skips both
    (db_dir / "plain.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * (PAGE_SZ - 16))
    (db_dir / "contact" / "contact.db-journal").write_bytes(b"\x00" * PAGE_SZ)
    all_targets_filtered = lldb_keys.collect_target_databases(db_dir)
    assert all_targets_filtered == all_targets
    assert "plain.db" not in all_targets_filtered

    captured_scripts_2 = []

    def capture_script_only(cmd, **_kwargs):
        import_arg = next(a for a in cmd if a.startswith("command script import "))
        script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
        captured_scripts_2.append(script_path.read_text(encoding="utf-8"))
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=capture_script_only):
        _capture_lldb_keys(1234, db_dir, all_targets, staged_multi, 10)

    # Execute generated LLDB hook script in isolated namespace against mock lldb
    ns: dict[str, object] = {}
    mock_lldb_mod = MagicMock()
    mock_lldb_mod.SBError.return_value.Success.return_value = True
    with patch.dict(sys.modules, {"lldb": mock_lldb_mod}):
        exec(compile(captured_scripts_2[0], "lldb_hook.py", "exec"), ns)

    # Test 6a: mac_salt path records direct enc_key cleanly
    mac_salt_contact = bytes(b ^ 0x3A for b in salt_contact)
    direct_frame = MagicMock()
    d_regs = {
        "x1": _make_reg(0x60001000),
        "x2": _make_reg(32),
        "x3": _make_reg(0x60002000),
        "x4": _make_reg(16),
    }
    direct_frame.FindRegister.side_effect = lambda n: d_regs.get(n)
    direct_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.side_effect = [
        contact_key,
        mac_salt_contact,
    ]
    assert ns["bp_pbkdf_callback"](direct_frame, None, None) is False  # only 1 of N shards matched
    assert "contact/contact.db" in ns["discovered"]

    # Test 6b: master passphrase on CCKeyDerivationPBKDF derives ALL remaining shards offline & marks complete
    ns2: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": mock_lldb_mod}):
        exec(compile(captured_scripts_2[0], "lldb_hook2.py", "exec"), ns2)
    pp_frame = MagicMock()
    pp_regs = {
        "x1": _make_reg(0x70001000),
        "x2": _make_reg(32),
        "x3": _make_reg(0x70002000),
        "x4": _make_reg(16),
    }
    pp_frame.FindRegister.side_effect = lambda n: pp_regs.get(n)
    pp_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.side_effect = [
        passphrase,
        salt_contact,
    ]
    assert ns2["bp_pbkdf_callback"](pp_frame, None, None) is True
    assert ns2["complete"] is True
    written_staged = json.loads(staged_multi.read_text(encoding="utf-8"))
    assert set(written_staged.keys()) == set(expected_keys.keys())
    for rel, key_b in expected_keys.items():
        assert written_staged[rel]["enc_key"] == key_b.hex()
    if sys.platform != "win32":
        assert staged_multi.stat().st_mode & 0o777 == 0o600


def test_lldb_required_dbs_ignore_empty_unopened_shard(tmp_path: Path, synthetic_passphrase_storage):
    """Empty DBs do not block early completion unless they have a non-empty WAL."""
    _account_dir, db_dir, passphrase, expected_keys, salts = synthetic_passphrase_storage
    empty_rel = "empty/empty.db"
    empty_salt = bytes.fromhex("66" * 16)
    _write_passphrase_encrypted_db(db_dir / empty_rel, passphrase, empty_salt, "")
    assert (db_dir / empty_rel).stat().st_size == PAGE_SZ
    all_targets = lldb_keys.collect_target_databases(db_dir)

    def _run_script(staged: Path) -> dict[str, object]:
        captured: list[str] = []

        def capture(cmd, **_kwargs):
            import_arg = next(a for a in cmd if a.startswith("command script import "))
            script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
            captured.append(script_path.read_text(encoding="utf-8"))
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=capture):
            _capture_lldb_keys(1234, db_dir, all_targets, staged, 10)
        ns: dict[str, object] = {}
        with patch.dict(sys.modules, {"lldb": MagicMock()}):
            exec(compile(captured[0], "lldb_hook_required.py", "exec"), ns)
        return ns

    ns = _run_script(tmp_path / "staged-empty.json")
    rels = list(expected_keys)
    assert empty_rel not in ns["required_dbs"]
    for idx, rel in enumerate(rels):
        ns["_record_key_for_salt"](expected_keys[rel], salts[rel])
        assert ns["complete"] is (idx == len(rels) - 1)

    # A non-empty WAL makes the shard required until its key is verified.
    (db_dir / (empty_rel + "-wal")).write_bytes(b"\x00" * PAGE_SZ)
    ns_wal = _run_script(tmp_path / "staged-wal.json")
    assert empty_rel in ns_wal["required_dbs"]
    for rel in rels:
        ns_wal["_record_key_for_salt"](expected_keys[rel], salts[rel])
    assert ns_wal["complete"] is False
    empty_key = derive_db_key_from_passphrase(passphrase, empty_salt)
    ns_wal["_record_key_for_salt"](empty_key, empty_salt)
    assert ns_wal["complete"] is True


def test_lldb_attach_failure_logs_redacted_diagnostic(tmp_path: Path, synthetic_passphrase_storage, caplog):
    """Attach failure logs actionable warning without leaking keys or raising out of run_lldb_extraction."""
    _account_dir, db_dir, _passphrase, _expected_keys, _salts = synthetic_passphrase_storage
    caplog.set_level("WARNING", logger="chatvault_mcp.crypto.lldb_keys")
    fake_proc = MagicMock(
        returncode=1,
        stdout="",
        stderr="error: attach failed ((os/kern) invalid argument) not allowed to attach to pid 42",
    )
    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", return_value=fake_proc):
        res = run_lldb_extraction(db_dir, tmp_path / "keys.json", pid=42, timeout_seconds=5)
    assert res == {}
    assert any("shadow-bootstrap" in rec.message for rec in caplog.records)


def test_lldb_breakpoint_command_syntax_real_lldb(tmp_path: Path):
    """Verify generated LLDB breakpoint, signal, and async script syntax directly against /usr/bin/lldb."""
    lldb_bin = Path("/usr/bin/lldb")
    true_bin = Path("/usr/bin/true")
    if not lldb_bin.is_file() or not true_bin.is_file():
        pytest.skip("/usr/bin/lldb or /usr/bin/true unavailable")

    hook_py = tmp_path / "lldb_shadow_hook.py"
    hook_py.write_text(
        "import lldb, time\n"
        "complete = False\n"
        "def bp_pbkdf_callback(frame, bp_loc, dict_):\n    return False\n"
        "def bp_crypt_callback(frame, bp_loc, dict_):\n    return False\n"
        "def bp_mode_callback(frame, bp_loc, dict_):\n    return False\n"
        "def run_until(timeout_s, kill_on_exit=False):\n"
        "    dbg = lldb.debugger\n"
        "    tgt = dbg.GetSelectedTarget()\n"
        "    proc = tgt.GetProcess()\n"
        "    dbg.SetAsync(True)\n"
        "    try:\n"
        "        proc.Continue()\n"
        "        deadline = time.monotonic() + float(timeout_s)\n"
        "        while time.monotonic() < deadline:\n"
        "            if proc.GetState() in (lldb.eStateExited, lldb.eStateDetached):\n"
        "                break\n"
        "            time.sleep(0.05)\n"
        "        if proc.GetState() not in (lldb.eStateExited, lldb.eStateDetached):\n"
        "            proc.Stop()\n"
        "            if kill_on_exit:\n"
        "                proc.Kill()\n"
        "    finally:\n"
        "        dbg.SetAsync(False)\n",
        encoding="utf-8",
    )
    hook_py.chmod(0o600)

    cmd = [
        str(lldb_bin),
        "--batch",
        "--no-lldbinit",
        "-o",
        f"target create {json.dumps(str(true_bin))}",
        "-o",
        f"command script import {json.dumps(str(hook_py))}",
        "-o",
        "process handle SIGPIPE SIGUSR1 SIGUSR2 SIGALRM SIGCHLD -p true -s false -n false",
        "-o",
        "breakpoint set -n CCKeyDerivationPBKDF",
        "-o",
        f"breakpoint command add -F {hook_py.stem}.bp_pbkdf_callback",
        "-o",
        "breakpoint set -n CCCrypt",
        "-o",
        f"breakpoint command add -F {hook_py.stem}.bp_crypt_callback",
        "-o",
        "breakpoint set -n CCCryptorCreate",
        "-o",
        f"breakpoint command add -F {hook_py.stem}.bp_crypt_callback",
        "-o",
        "breakpoint set -n CCCryptorCreateWithMode",
        "-o",
        f"breakpoint command add -F {hook_py.stem}.bp_mode_callback",
        "-o",
        "process launch --stop-at-entry",
        "-o",
        f"script {hook_py.stem}.run_until(2.0, kill_on_exit=True)",
        "-o",
        "quit",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    assert res.returncode == 0
    combined = (res.stdout or "") + (res.stderr or "")
    assert "invalid combination of options" not in combined.lower()
    assert "error:" not in (res.stderr or "").lower()


def test_shadow_lldb_cmd_includes_signal_handle_and_run_until(synthetic_passphrase_storage, tmp_path: Path):
    """ShadowWeChatBootstrap._capture_shadow_lldb sets signal handling, stop-at-entry launch, and run_until."""
    account_dir, db_dir, _passphrase, _expected_keys, _salts = synthetic_passphrase_storage
    shadow_app = tmp_path / "WeChat.app"
    macos = shadow_app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    fake_bin = macos / "WeChat"
    fake_bin.write_bytes(b"#!/bin/sh\n")
    fake_bin.chmod(0o755)
    (shadow_app / "Contents" / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>'
        '<key>CFBundleIdentifier</key><string>com.tencent.xinWeChat</string>'
        '<key>CFBundleExecutable</key><string>WeChat</string>'
        "</dict></plist>",
        encoding="utf-8",
    )
    shadow_home = tmp_path / "shadow-home"
    shadow_home.mkdir()
    bootstrap = ShadowWeChatBootstrap(work_root=tmp_path / "work")
    seen_cmds = []

    def fake_run(cmd, **_kwargs):
        seen_cmds.append(cmd)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("chatvault_mcp.crypto.passphrase_keys.subprocess.run", side_effect=fake_run):
        bootstrap._capture_shadow_lldb(
            shadow_app,
            shadow_home,
            db_dir,
            lldb_keys.collect_target_databases(db_dir),
            timeout_seconds=12,
            pid=None,
        )
    cmd = seen_cmds[0]
    assert "process handle SIGPIPE SIGUSR1 SIGUSR2 SIGALRM SIGCHLD -p true -s false -n false" in cmd
    assert "process launch --stop-at-entry" in cmd
    assert any(c.startswith("script ") and "run_until(12.0, kill_on_exit=True)" in c for c in cmd)


def test_capture_lldb_keys_timeout_runs_best_effort_detach(tmp_path: Path) -> None:
    """P2 #10: Timed-out lldb capture uses start_new_session=True and triggers best-effort detach."""
    db_dir = tmp_path / "db_storage"
    db_dir.mkdir(parents=True)
    staged_file = tmp_path / "staged.json"

    calls: list[dict[str, object]] = []

    def fake_run(cmd, **kwargs):
        calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        if len(calls) == 1:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=fake_run):
        res = _capture_lldb_keys(1234, db_dir, {"chat.db": b"x" * 4096}, staged_file, 10)

    assert res is None
    assert not staged_file.exists()
    assert len(calls) == 2
    assert calls[0]["kwargs"].get("start_new_session") is True
    assert calls[1]["cmd"] == [
        "lldb",
        "--batch",
        "--no-lldbinit",
        "-p",
        "1234",
        "-o",
        "process detach",
        "-o",
        "quit",
    ]
    assert calls[1]["kwargs"].get("start_new_session") is True


def test_shadow_preflight_risks_and_openssl_sqlite3_lldb_hooks(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    """Preflight warns on pinned uchg / running WeChat, and LLDB captures OpenSSL/SQLCipher hooks."""
    _account_dir, db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage

    # 1. Preflight warnings for uchg + running WeChat PID
    pinned_app = _make_synthetic_wechat_app(tmp_path / "PinnedWeChat.app")
    app_bin = pinned_app / "Contents" / "MacOS" / "WeChat"
    uf_immutable = getattr(stat, "UF_IMMUTABLE", 0)
    try:
        if sys.platform == "darwin" and hasattr(os, "chflags") and uf_immutable:
            os.chflags(app_bin, os.lstat(app_bin).st_flags | uf_immutable)
        with patch("chatvault_mcp.crypto.passphrase_keys.find_wechat_pid", return_value=9999):
            warns = inspect_shadow_bootstrap_risks(pinned_app)
        assert any("running (pid 9999)" in w for w in warns)
        if sys.platform == "darwin" and hasattr(os, "chflags") and uf_immutable:
            assert any("uchg" in w for w in warns)
    finally:
        _clear_immutable_flags(pinned_app)

    # 2. Register extraction helpers for PKCS5_PBKDF2_HMAC, EVP_CipherInit_ex, sqlite3_key(_v2)
    ossl_arm = {
        "x0": _make_reg(0x1001),
        "x1": _make_reg((1 << 32) | 32),
        "x2": _make_reg(0x1002),
        "x3": _make_reg(16),
    }
    ossl_frame = MagicMock()
    ossl_frame.FindRegister.side_effect = lambda n: ossl_arm.get(n)
    assert get_openssl_pbkdf_registers(ossl_frame) == (0x1001, 32, 0x1002, 16)

    evp_frame = MagicMock()
    evp_frame.FindRegister.side_effect = lambda n: {"rcx": _make_reg(0x2002)}.get(n)
    assert get_evp_key_register(evp_frame) == 0x2002

    sql_v2_frame = MagicMock()
    sql_v2_frame.FindRegister.side_effect = lambda n: {"x2": _make_reg(0x3003), "x3": _make_reg(99)}.get(n)
    assert get_sqlite3_key_registers(sql_v2_frame, v2=True) == (0x3003, 99)

    # 3. Generated LLDB script supports PKCS5_PBKDF2_HMAC (64-hex ASCII) & sqlite3_key_v2
    staged_file = tmp_path / "staged_ossl.json"
    all_targets = lldb_keys.collect_target_databases(db_dir)
    captured_scripts: list[tuple[list[str], str]] = []

    def capture_run(cmd, **_kwargs):
        import_arg = next(a for a in cmd if a.startswith("command script import "))
        script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
        captured_scripts.append((list(cmd), script_path.read_text(encoding="utf-8")))
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=capture_run):
        _capture_lldb_keys(1234, db_dir, all_targets, staged_file, 10)

    lldb_cmd, script_text = captured_scripts[0]
    assert "breakpoint set -n PKCS5_PBKDF2_HMAC" in lldb_cmd
    assert "breakpoint set -n EVP_CipherInit_ex" in lldb_cmd
    assert "breakpoint set -n sqlite3_key" in lldb_cmd
    assert "breakpoint set -n sqlite3_key_v2" in lldb_cmd

    ns: dict[str, object] = {}
    mock_lldb = MagicMock()
    mock_lldb.SBError.return_value.Success.return_value = True
    with patch.dict(sys.modules, {"lldb": mock_lldb}):
        exec(compile(script_text, "lldb_ossl_hook.py", "exec"), ns)

    contact_salt = _salts["contact/contact.db"]
    ossl_exec_frame = MagicMock()
    ossl_exec_frame.FindRegister.side_effect = lambda n: {
        "x0": _make_reg(0x80001000),
        "x1": _make_reg(64),
        "x2": _make_reg(0x80002000),
        "x3": _make_reg(16),
    }.get(n)
    ossl_exec_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.side_effect = [
        passphrase.hex().encode("ascii"),
        contact_salt,
    ]
    assert ns["bp_openssl_pbkdf_callback"](ossl_exec_frame, None, None) is True
    assert ns["complete"] is True
    staged_data = json.loads(staged_file.read_text(encoding="utf-8"))
    assert staged_data["contact/contact.db"]["enc_key"] == expected_keys["contact/contact.db"].hex()

    # Also test sqlite3_key_v2 99-byte x'<64hex><32hex>' keyspec capture
    ns_sql: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": mock_lldb}):
        exec(compile(script_text, "lldb_sql_hook.py", "exec"), ns_sql)
    contact_key = expected_keys["contact/contact.db"]
    raw_spec = f"x'{contact_key.hex()}{contact_salt.hex()}'".encode("ascii")
    sql_frame = MagicMock()
    sql_frame.FindRegister.side_effect = lambda n: {"x2": _make_reg(0x90001000), "x3": _make_reg(99)}.get(n)
    sql_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.return_value = raw_spec
    ns_sql["bp_sqlite3_key_v2_callback"](sql_frame, None, None)
    assert ns_sql["discovered"]["contact/contact.db"]["enc_key"] == contact_key.hex()



def _capture_generated_lldb_script(
    db_dir: Path,
    staged_keys: Path,
    timeout_seconds: int = 10,
    staged_passphrase: Path | None = None,
) -> str:
    all_targets = lldb_keys.collect_target_databases(db_dir)
    captured: list[str] = []

    def capture_run(cmd, **_kwargs):
        import_arg = next(a for a in cmd if a.startswith("command script import "))
        script_path = Path(json.loads(import_arg.removeprefix("command script import ")))
        captured.append(script_path.read_text(encoding="utf-8"))
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("chatvault_mcp.crypto.lldb_keys.subprocess.run", side_effect=capture_run):
        if staged_passphrase is None:
            _capture_lldb_keys(1234, db_dir, all_targets, staged_keys, timeout_seconds)
        else:
            _capture_lldb_keys(
                1234,
                db_dir,
                all_targets,
                staged_keys,
                timeout_seconds,
                staged_passphrase=staged_passphrase,
            )
    assert len(captured) == 1
    return captured[0]


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0
        self.on_sleep = None

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)
        self.sleeps += 1
        if self.on_sleep is not None:
            self.on_sleep(self)


class _FakeLldbProcess:
    def __init__(self, lldb_mod) -> None:
        self.lldb_mod = lldb_mod
        self.state = lldb_mod.eStateRunning
        self.continue_calls = 0
        self.stop_calls = 0

    def IsValid(self) -> bool:
        return True

    def Continue(self) -> None:
        self.continue_calls += 1
        self.state = self.lldb_mod.eStateRunning

    def GetState(self) -> int:
        return self.state

    def Stop(self) -> None:
        self.stop_calls += 1
        self.state = self.lldb_mod.eStateStopped


class _FakeLldbDebugger:
    def __init__(self, proc) -> None:
        self.proc = proc
        self.async_calls: list[bool] = []

    def SetAsync(self, value: bool) -> None:
        self.async_calls.append(value)

    def GetSelectedTarget(self):
        return SimpleNamespace(GetProcess=lambda: self.proc)


def _load_lldb_run_until_namespace(script_text: str):
    lldb_mod = SimpleNamespace(
        eStateStopped=1,
        eStateRunning=2,
        eStateExited=3,
        eStateDetached=4,
    )
    proc = _FakeLldbProcess(lldb_mod)
    dbg = _FakeLldbDebugger(proc)
    lldb_mod.debugger = dbg
    ns: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": lldb_mod}):
        exec(compile(script_text, "lldb_run_until.py", "exec"), ns)
    return ns, proc, dbg


def test_lldb_run_until_waits_for_all_core_dbs_before_settling(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, _passphrase, expected_keys, _salts = synthetic_passphrase_storage
    script_text = _capture_generated_lldb_script(db_dir, tmp_path / "settle_incomplete.json")
    ns, proc, dbg = _load_lldb_run_until_namespace(script_text)
    clock = _FakeClock()
    ns["time"] = clock
    assert ns["core_dbs"] == {
        "contact/contact.db",
        "session/session.db",
        "message/message_0.db",
        "message/nested/message_1.db",
    }

    def fake_scan(proc_obj, max_seconds=30.0):
        ns["discovered"]["contact/contact.db"] = {
            "enc_key": expected_keys["contact/contact.db"].hex()
        }
        ns["complete"] = False

    ns["_scan_initial_memory"] = fake_scan
    ns["run_until"](10.0)
    assert proc.continue_calls == 1
    assert clock.now == pytest.approx(10.0, abs=0.2)
    assert proc.stop_calls == 1
    assert dbg.async_calls == [True, False]


def test_lldb_run_until_settles_once_all_core_dbs_found(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage
    _write_passphrase_encrypted_db(
        db_dir / "archive" / "archive.db",
        passphrase,
        bytes.fromhex("77" * 16),
        "CREATE TABLE t(x INT);",
    )
    script_text = _capture_generated_lldb_script(db_dir, tmp_path / "settle_complete.json")
    ns, proc, dbg = _load_lldb_run_until_namespace(script_text)
    clock = _FakeClock()
    ns["time"] = clock
    assert "archive/archive.db" in ns["required_dbs"]
    assert "archive/archive.db" not in ns["core_dbs"]

    def fake_scan(proc_obj, max_seconds=30.0):
        for rel, key_bytes in expected_keys.items():
            ns["discovered"][rel] = {"enc_key": key_bytes.hex()}
        ns["complete"] = False

    ns["_scan_initial_memory"] = fake_scan
    ns["run_until"](10.0)
    assert proc.continue_calls == 1
    assert clock.now == pytest.approx(4.0, abs=0.2)
    assert proc.stop_calls == 1
    assert dbg.async_calls == [True, False]


def test_lldb_run_until_waits_for_uncaptured_passphrase_after_complete(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, _passphrase, expected_keys, _salts = synthetic_passphrase_storage
    staged_passphrase = tmp_path / "wait_pass.key"
    script_text = _capture_generated_lldb_script(
        db_dir, tmp_path / "wait_keys.json", staged_passphrase=staged_passphrase
    )
    ns, proc, _dbg = _load_lldb_run_until_namespace(script_text)
    clock = _FakeClock()
    ns["time"] = clock

    def fake_scan(proc_obj, max_seconds=30.0):
        for rel, key_bytes in expected_keys.items():
            ns["discovered"][rel] = {"enc_key": key_bytes.hex()}
        ns["complete"] = True

    ns["_scan_initial_memory"] = fake_scan
    assert ns["passphrase_wanted"] is True
    assert ns["_search_done"]() is False
    ns["run_until"](10.0)
    assert proc.continue_calls == 1
    assert clock.now == pytest.approx(10.0, abs=0.2)
    assert not staged_passphrase.exists()
    assert ns["passphrase_captured"] is False


def test_lldb_run_until_stops_after_passphrase_captured(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, passphrase, expected_keys, _salts = synthetic_passphrase_storage
    staged_passphrase = tmp_path / "captured_pass.key"
    script_text = _capture_generated_lldb_script(
        db_dir, tmp_path / "captured_keys.json", staged_passphrase=staged_passphrase
    )
    ns, proc, _dbg = _load_lldb_run_until_namespace(script_text)
    clock = _FakeClock()
    ns["time"] = clock

    def fake_scan(proc_obj, max_seconds=30.0):
        for rel, key_bytes in expected_keys.items():
            ns["discovered"][rel] = {"enc_key": key_bytes.hex()}
        ns["complete"] = True

    def on_sleep(fake_clock):
        if fake_clock.sleeps == 10 and not ns["passphrase_captured"]:
            ns["_persist_passphrase"](passphrase)

    clock.on_sleep = on_sleep
    ns["_scan_initial_memory"] = fake_scan
    ns["run_until"](10.0)
    assert proc.continue_calls == 1
    assert clock.now == pytest.approx(1.0, abs=0.2)
    assert staged_passphrase.read_text(encoding="utf-8") == passphrase.hex()
    assert ns["passphrase_captured"] is True


def test_lldb_breakpoints_capture_passphrase_when_already_complete(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, passphrase, expected_keys, salts = synthetic_passphrase_storage
    mock_lldb = MagicMock()
    mock_lldb.SBError.return_value.Success.return_value = True

    staged_pp_pbkdf = tmp_path / "bp_pbkdf_pass.key"
    script_pbkdf = _capture_generated_lldb_script(
        db_dir, tmp_path / "bp_pbkdf_keys.json", staged_passphrase=staged_pp_pbkdf
    )
    ns_pbkdf: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": mock_lldb}):
        exec(compile(script_pbkdf, "lldb_bp_pbkdf.py", "exec"), ns_pbkdf)
    for rel, key_bytes in expected_keys.items():
        ns_pbkdf["discovered"][rel] = {"enc_key": key_bytes.hex()}
    ns_pbkdf["complete"] = True
    contact_salt = salts["contact/contact.db"]
    pbkdf_frame = MagicMock()
    pbkdf_regs = {
        "x0": _make_reg(2),
        "x5": _make_reg(5),
        "x6": _make_reg(256000),
        "x1": _make_reg(0x70001000),
        "x2": _make_reg(32),
        "x3": _make_reg(0x70002000),
        "x4": _make_reg(16),
    }
    pbkdf_frame.FindRegister.side_effect = lambda n: pbkdf_regs.get(n)
    pbkdf_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.side_effect = [
        passphrase,
        contact_salt,
    ]
    assert ns_pbkdf["bp_pbkdf_callback"](pbkdf_frame, None, None) is True
    assert staged_pp_pbkdf.read_text(encoding="utf-8") == passphrase.hex()
    assert ns_pbkdf["passphrase_captured"] is True

    staged_pp_sql = tmp_path / "bp_sql_pass.key"
    script_sql = _capture_generated_lldb_script(
        db_dir, tmp_path / "bp_sql_keys.json", staged_passphrase=staged_pp_sql
    )
    ns_sql: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": mock_lldb}):
        exec(compile(script_sql, "lldb_bp_sql.py", "exec"), ns_sql)
    for rel, key_bytes in expected_keys.items():
        ns_sql["discovered"][rel] = {"enc_key": key_bytes.hex()}
    ns_sql["complete"] = True
    sql_frame = MagicMock()
    sql_regs = {"x1": _make_reg(0x80001000), "x2": _make_reg(32)}
    sql_frame.FindRegister.side_effect = lambda n: sql_regs.get(n)
    sql_frame.GetThread.return_value.GetProcess.return_value.ReadMemory.return_value = passphrase
    assert ns_sql["bp_sqlite3_key_callback"](sql_frame, None, None) is True
    assert staged_pp_sql.read_text(encoding="utf-8") == passphrase.hex()
    assert ns_sql["passphrase_captured"] is True


def test_lldb_pbkdf_args_compatible_arm64_x86_64_and_missing_registers(
    synthetic_passphrase_storage, tmp_path: Path
) -> None:
    _account_dir, db_dir, _passphrase, _expected_keys, _salts = synthetic_passphrase_storage
    script_text = _capture_generated_lldb_script(db_dir, tmp_path / "compat_keys.json")
    ns: dict[str, object] = {}
    with patch.dict(sys.modules, {"lldb": MagicMock()}):
        exec(compile(script_text, "lldb_pbkdf_args.py", "exec"), ns)
    compat = ns["_pbkdf_args_compatible"]

    def frame_for(regs, *, fail=False):
        frame = MagicMock()
        if fail:
            frame.FindRegister.side_effect = RuntimeError("registers unavailable")
        else:
            frame.FindRegister.side_effect = lambda name: regs.get(name)
        return frame

    assert compat(frame_for({"x0": _make_reg(2), "x5": _make_reg(5), "x6": _make_reg(256000)})) is True
    assert compat(frame_for({"x0": _make_reg(2), "x5": _make_reg(5), "x6": _make_reg(1000)})) is False
    assert compat(frame_for({"x0": _make_reg(1), "x5": _make_reg(5), "x6": _make_reg(256000)})) is False
    assert compat(frame_for({"x0": _make_reg(2), "x5": _make_reg(4), "x6": _make_reg(256000)})) is False
    assert compat(frame_for({"rdi": _make_reg(2), "r9": _make_reg(5)})) is True
    assert compat(frame_for({"rdi": _make_reg(1), "r9": _make_reg(5)})) is False
    assert compat(frame_for({"rdi": _make_reg(2), "r9": _make_reg(6)})) is False
    assert compat(frame_for({})) is True
    assert compat(frame_for({"x0": _make_reg(2), "x5": _make_reg(5, valid=False)})) is True
    assert compat(frame_for({}, fail=True)) is True
