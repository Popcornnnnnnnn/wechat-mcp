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

"""Comprehensive tests for SQLite WAL replay, incremental WAL sync, and crypto hardening."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
import sqlite3
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import create_empty_sqlite_db_with_reserve
from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from wechat_mcp.config import WeChatConfig
from wechat_mcp.crypto.decrypt import (
    HMAC_SZ,
    IV_SZ,
    PAGE_SZ,
    SALT_SZ,
    decrypt_database,
    decrypt_page,
    derive_mac_key,
    encrypt_database,
    encrypt_page,
    verify_page1_hmac,
    verify_page_hmac,
)
from wechat_mcp.crypto.sync import (
    DatabaseCategory,
    DatabaseEntry,
    SyncManager,
    SyncStatus,
    _wal_checksum_bytes,
    checkpoint_wal_cli,
    checkpoint_wal_ctypes,
    checkpoint_wal_pure_python,
    is_stale,
    parse_committed_wal_frames,
    sync_database_file,
    sync_one_database,
)


def _build_wal_bytes(
    frames: List[Tuple[int, int, bytes]],
    *,
    magic: int = 0x377F0682,
    version: int = 3007000,
    page_size: int = PAGE_SZ,
    seq: int = 1,
    salt: Tuple[int, int] = (0x12345678, 0x9ABCDEF0),
    frame_salts: Optional[List[Tuple[int, int]]] = None,
    corrupt_hdr_cksum: bool = False,
    corrupt_frame_idx: Optional[int] = None,
) -> bytes:
    le_words = magic == 0x377F0682
    hdr_prefix = struct.pack(">IIIIII", magic, version, page_size, seq, salt[0], salt[1])
    s0, s1 = _wal_checksum_bytes(hdr_prefix, le_words)
    if corrupt_hdr_cksum:
        s0 ^= 0x1
    buf = bytearray(hdr_prefix + struct.pack(">II", s0, s1))

    for idx, (pgno, db_size, page_data) in enumerate(frames):
        assert len(page_data) == page_size
        fsalt = frame_salts[idx] if frame_salts else salt
        fh_prefix = struct.pack(">IIII", pgno, db_size, fsalt[0], fsalt[1])
        if pgno != 0 and fsalt == salt:
            s0, s1 = _wal_checksum_bytes(fh_prefix[:8], le_words, s0, s1)
            s0, s1 = _wal_checksum_bytes(page_data, le_words, s0, s1)
        out_s0, out_s1 = (s0 ^ 0xFFFF, s1) if corrupt_frame_idx == idx else (s0, s1)
        buf.extend(fh_prefix + struct.pack(">II", out_s0, out_s1) + page_data)
    return bytes(buf)


def _make_plain_wal_pages(tmp_path: Path, sql_batches: List[str]) -> Tuple[bytes, List[Tuple[int, bytes, int]]]:
    """Create a real SQLite WAL database and return (initial_db_bytes, [(pgno, plain_page, db_size)])."""
    db_path = tmp_path / "wal_gen.db"
    create_empty_sqlite_db_with_reserve(db_path)
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.executescript(sql_batches[0])
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    base_bytes = db_path.read_bytes()

    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        for stmt in sql_batches[1:]:
            conn.executescript(stmt)
            conn.commit()
        wal_path = Path(str(db_path) + "-wal")
        committed_pages, committed_db_size = parse_committed_wal_frames(wal_path, page_size=PAGE_SZ)
        raw_wal = wal_path.read_bytes()

    # Reconstruct frame list preserving commit boundary on the last committed frame
    hdr = raw_wal[:32]
    _, _, pg_sz, _, hs1, hs2, _, _ = struct.unpack(">IIIIIIII", hdr)
    le_words = struct.unpack(">I", hdr[:4])[0] == 0x377F0682
    s0, s1 = struct.unpack(">II", hdr[24:32])
    frame_len = 24 + pg_sz
    out_frames: List[Tuple[int, bytes, int]] = []
    pos = 32
    while pos + frame_len <= len(raw_wal):
        frame = raw_wal[pos : pos + frame_len]
        pos += frame_len
        pgno, db_size, fs1, fs2, fc0, fc1 = struct.unpack(">IIIIII", frame[:24])
        if pgno == 0 or (fs1, fs2) != (hs1, hs2):
            break
        s0, s1 = _wal_checksum_bytes(frame[:8], le_words, s0, s1)
        s0, s1 = _wal_checksum_bytes(frame[24:], le_words, s0, s1)
        if (s0, s1) != (fc0, fc1):
            break
        out_frames.append((pgno, frame[24:], db_size))
    assert committed_pages and committed_db_size > 0
    return base_bytes, out_frames


def test_parse_wal_magic_le_and_be_and_page_sizes(tmp_path: Path):
    for magic in (0x377F0682, 0x377F0683):
        for pgsz in (1024, 4096, 8192):
            p1 = b"A" * pgsz
            p2 = b"B" * pgsz
            wal_p = tmp_path / f"wal_{magic:x}_{pgsz}.wal"
            wal_p.write_bytes(
                _build_wal_bytes([(1, 0, p1), (2, 2, p2)], magic=magic, page_size=pgsz)
            )
            pages, db_size = parse_committed_wal_frames(wal_p, page_size=pgsz)
            assert db_size == 2
            assert pages == {1: p1, 2: p2}


def test_parse_wal_header_validation_rejects_corrupt_headers(tmp_path: Path):
    base_db = tmp_path / "base.db"
    base_db.write_bytes(b"\x00" * PAGE_SZ)

    cases = [
        ("bad_magic", _build_wal_bytes([], magic=0x11223344)),
        ("bad_version", _build_wal_bytes([], version=3007001)),
        ("bad_pgsz_nonpow2", _build_wal_bytes([], page_size=3000)),
        ("bad_pgsz_small", _build_wal_bytes([], page_size=256)),
        ("bad_hdr_cksum", _build_wal_bytes([], corrupt_hdr_cksum=True)),
    ]
    for name, raw in cases:
        wal_p = tmp_path / f"{name}.wal"
        wal_p.write_bytes(raw)
        with pytest.raises(ValueError):
            parse_committed_wal_frames(wal_p)
        assert checkpoint_wal_pure_python(base_db, wal_p) is False

    # Mismatched expected page_size
    wal_4k = tmp_path / "4k.wal"
    wal_4k.write_bytes(_build_wal_bytes([(1, 1, b"X" * PAGE_SZ)], page_size=4096))
    with pytest.raises(ValueError):
        parse_committed_wal_frames(wal_4k, page_size=8192)


def test_parse_wal_frame_boundaries_salt_cksum_uncommitted_pgno0_and_shrink(tmp_path: Path):
    p1 = b"1" * PAGE_SZ
    p2 = b"2" * PAGE_SZ
    p3 = b"3" * PAGE_SZ
    p1_new = b"N" * PAGE_SZ

    # 1. Salt mismatch stops replay after txn 1
    wal_salt = tmp_path / "salt.wal"
    wal_salt.write_bytes(
        _build_wal_bytes(
            [(1, 1, p1), (2, 2, p2)],
            frame_salts=[(0x12345678, 0x9ABCDEF0), (0xDEAD, 0xBEEF)],
        )
    )
    pages, db_size = parse_committed_wal_frames(wal_salt, page_size=PAGE_SZ)
    assert db_size == 1
    assert pages == {1: p1}

    # 2. Corrupt frame checksum discards uncommitted txn 2 while keeping txn 1
    wal_cksum = tmp_path / "cksum.wal"
    wal_cksum.write_bytes(
        _build_wal_bytes(
            [(1, 1, p1), (2, 0, p2), (2, 2, p3)],
            corrupt_frame_idx=2,
        )
    )
    pages, db_size = parse_committed_wal_frames(wal_cksum, page_size=PAGE_SZ)
    assert db_size == 1
    assert pages == {1: p1}

    # 3. Uncommitted trailing frames discarded
    wal_uncomm = tmp_path / "uncomm.wal"
    wal_uncomm.write_bytes(
        _build_wal_bytes([(1, 1, p1), (2, 0, p2), (3, 0, p3)])
    )
    pages, db_size = parse_committed_wal_frames(wal_uncomm, page_size=PAGE_SZ)
    assert db_size == 1
    assert pages == {1: p1}

    # 4. pgno == 0 stops immediately
    wal_pg0 = tmp_path / "pg0.wal"
    wal_pg0.write_bytes(
        _build_wal_bytes([(1, 1, p1), (0, 2, p2), (2, 2, p3)])
    )
    pages, db_size = parse_committed_wal_frames(wal_pg0, page_size=PAGE_SZ)
    assert db_size == 1
    assert pages == {1: p1}

    # 5. DB shrink truncation filters out pages > committed_db_size and truncates snap_db
    db_shrink = tmp_path / "shrink.db"
    db_shrink.write_bytes(b"\xAA" * (PAGE_SZ * 3))
    wal_shrink = tmp_path / "shrink.db-wal"
    wal_shrink.write_bytes(
        _build_wal_bytes([(3, 3, p3), (1, 2, p1_new)])
    )
    assert checkpoint_wal_pure_python(db_shrink, wal_shrink, page_size=PAGE_SZ) is True
    assert db_shrink.stat().st_size == PAGE_SZ * 2
    assert db_shrink.read_bytes()[:PAGE_SZ] == p1_new
    assert wal_shrink.stat().st_size == 0


def test_incremental_wal_sync_equivalence_growth_and_fallback(tmp_path: Path):
    key = b"\x77" * 32
    salt = b"\x12" * SALT_SZ
    base_plain, wal_frames = _make_plain_wal_pages(
        tmp_path,
        [
            "CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO items VALUES(1, 'init');",
            "".join(f"INSERT INTO items(body) VALUES('row-{i}-{'x' * 200}');" for i in range(40)),
        ],
    )

    src_dir = tmp_path / "src"
    dec_dir = tmp_path / "dec"
    full_dec_dir = tmp_path / "full_dec"
    src_dir.mkdir()

    plain_base_file = tmp_path / "plain_base.db"
    plain_base_file.write_bytes(base_plain)

    src_db = src_dir / "chat.db"
    encrypt_database(plain_base_file, src_db, key, salt=salt)
    dst_db = dec_dir / "chat.db"

    entry = DatabaseEntry(
        rel_path="chat.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_MESSAGE,
        is_encrypted=True,
        has_wal=False,
        wal_size=0,
        mtime=src_db.stat().st_mtime,
        wal_mtime=0.0,
    )

    # 1. Initial full sync creates dst_db + .syncstate.json
    res1 = sync_database_file(entry, dst_db, key)
    assert res1.status == SyncStatus.SYNCED
    state_file = Path(str(dst_db) + ".syncstate.json")
    assert state_file.is_file()
    if sys.platform != "win32":
        assert state_file.stat().st_mode & 0o777 == 0o600

    # 2. Encrypt WAL frames with same DB salt/mac_key and attach -wal
    mac_key = derive_mac_key(key, salt)
    enc_frames: List[Tuple[int, int, bytes]] = []
    for pgno, pdata, db_sz in wal_frames:
        enc_p = encrypt_page(
            key,
            mac_key,
            pdata,
            pgno,
            salt=salt if pgno == 1 else None,
        )
        enc_frames.append((pgno, db_sz, enc_p))

    src_wal = Path(str(src_db) + "-wal")
    src_wal.write_bytes(_build_wal_bytes(enc_frames))
    # Ensure WAL mtime is strictly newer than dst_db
    future_ns = dst_db.stat().st_mtime_ns + 5_000_000_000
    os.utime(src_wal, ns=(future_ns, future_ns))

    entry_wal = DatabaseEntry(
        rel_path="chat.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_MESSAGE,
        is_encrypted=True,
        has_wal=True,
        wal_size=src_wal.stat().st_size,
        mtime=src_db.stat().st_mtime,
        wal_mtime=src_wal.stat().st_mtime,
    )

    # Incremental sync should succeed without touching full decrypt_database
    with patch("wechat_mcp.crypto.sync.decrypt_database") as mock_full_decrypt:
        res2 = sync_database_file(entry_wal, dst_db, key)
        assert res2.status == SyncStatus.SYNCED
        mock_full_decrypt.assert_not_called()

    # Normalize check: Page 1 bytes [18:20] should be b"\x01\x01" for ro compatibility
    assert dst_db.read_bytes()[18:20] == b"\x01\x01"

    # Full sync reference DB for equivalence
    full_dst = full_dec_dir / "chat.db"
    assert sync_database_file(entry_wal, full_dst, key, force=True).status == SyncStatus.SYNCED

    with (
        contextlib.closing(sqlite3.connect(f"{dst_db.resolve().as_uri()}?mode=ro", uri=True)) as inc_conn,
        contextlib.closing(sqlite3.connect(f"{full_dst.resolve().as_uri()}?mode=ro", uri=True)) as full_conn,
    ):
        assert inc_conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        assert inc_conn.execute("SELECT COUNT(*), MIN(id), MAX(id) FROM items;").fetchone() == (
            full_conn.execute("SELECT COUNT(*), MIN(id), MAX(id) FROM items;").fetchone()
        )
        assert inc_conn.execute("SELECT id, body FROM items ORDER BY id;").fetchall() == (
            full_conn.execute("SELECT id, body FROM items ORDER BY id;").fetchall()
        )

    # 3. Automatic fallback when main DB mtime changes
    new_ns = src_db.stat().st_mtime_ns + 2_000_000_000
    os.utime(src_db, ns=(new_ns, new_ns))
    entry_changed = DatabaseEntry(
        rel_path="chat.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_MESSAGE,
        is_encrypted=True,
        has_wal=True,
        wal_size=src_wal.stat().st_size,
        mtime=src_db.stat().st_mtime,
        wal_mtime=src_wal.stat().st_mtime,
    )
    res3 = sync_database_file(entry_changed, dst_db, key)
    assert res3.status == SyncStatus.SYNCED


def test_crypto_custom_page_size_reserve_and_strict_checks(tmp_path: Path):
    key = b"\xAB" * 32
    salt = b"\xCD" * SALT_SZ
    mac_key = derive_mac_key(key, salt)

    for page_size, reserve in ((4096, 96), (8192, 80)):
        plain = tmp_path / f"plain_{page_size}_{reserve}.db"
        p1 = b"SQLite format 3\x00" + os.urandom(page_size - reserve - 16) + (b"\x00" * reserve)
        p2 = os.urandom(page_size - reserve) + (b"\x00" * reserve)
        plain.write_bytes(p1 + p2)

        enc = tmp_path / f"enc_{page_size}_{reserve}.db"
        encrypt_database(plain, enc, key, salt=salt, page_size=page_size, reserve=reserve)
        if sys.platform != "win32":
            assert enc.stat().st_mode & 0o777 == 0o600

        raw = enc.read_bytes()
        assert verify_page1_hmac(raw[:page_size], key, page_size=page_size, reserve=reserve) is True
        assert verify_page_hmac(raw[page_size:], 2, mac_key, page_size=page_size, reserve=reserve) is True
        assert decrypt_page(key, raw[:page_size], 1, page_size=page_size, reserve=reserve) == p1
        assert decrypt_page(key, raw[page_size:], 2, page_size=page_size, reserve=reserve) == p2

        dec = tmp_path / f"dec_{page_size}_{reserve}.db"
        assert decrypt_database(enc, dec, key.hex(), page_size=page_size, reserve=reserve) is True
        assert dec.read_bytes() == p1 + p2

    # Invalid reserve / page_size / non-hex string / partial DB rejected
    with pytest.raises(ValueError):
        verify_page1_hmac(b"\x00" * 4096, key, page_size=4096, reserve=IV_SZ + HMAC_SZ - 1)
    with pytest.raises(ValueError):
        decrypt_page(key, b"\x00" * 100, 1, page_size=4096, reserve=80)

    enc_4k = tmp_path / "enc_4096_96.db"
    # 32-char UTF-8 string must NOT be silently accepted as 32 raw bytes
    assert decrypt_database(enc_4k, tmp_path / "badkey.db", "z" * 32) is False
    # Partial trailing DB rejected
    partial = tmp_path / "partial.db"
    partial.write_bytes(enc_4k.read_bytes()[:-10])
    assert decrypt_database(partial, tmp_path / "badpartial.db", key) is False


def test_sync_audit_hardening(tmp_path: Path):
    key = b"\x22" * 32

    # 1. checkpoint_wal_cli validates 64-hex key and checks busy == 0
    assert checkpoint_wal_cli(Path("/usr/local/bin/sqlcipher"), tmp_path / "a.db", "not_hex';--") is False
    with patch(
        "wechat_mcp.crypto.sync.subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok\n1|5|0\n"),
    ):
        assert checkpoint_wal_cli(Path("/usr/local/bin/sqlcipher"), tmp_path / "a.db", key.hex()) is False
    with patch(
        "wechat_mcp.crypto.sync.subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok\n0|5|5\n"),
    ):
        assert checkpoint_wal_cli(Path("/usr/local/bin/sqlcipher"), tmp_path / "a.db", key.hex()) is True

    # 2. checkpoint_wal_ctypes closes db_ptr even on sqlite3_open error & frees errmsg
    mock_lib = MagicMock()
    mock_lib.sqlite3_open.side_effect = lambda _path, ptr_ref: (
        setattr(ptr_ref._obj, "value", 0x1234) or 1
    )
    with (
        patch("wechat_mcp.crypto.sync._SQLCIPHER_LIB_PATHS", (str(tmp_path / "libsqlcipher.dylib"),)),
        patch("wechat_mcp.crypto.sync.Path.is_file", return_value=True),
        patch("wechat_mcp.crypto.sync.ctypes.CDLL", return_value=mock_lib),
    ):
        assert checkpoint_wal_ctypes(tmp_path / "a.db", key) is False
        mock_lib.sqlite3_close.assert_called_once()

    # 3. is_stale treats missing, <PAGE_SZ, or non-multiple of PAGE_SZ dst_path as stale
    src_db = tmp_path / "src.db"
    src_db.write_bytes(b"\x00" * PAGE_SZ)
    dst_db = tmp_path / "dst.db"
    assert is_stale(src_db, dst_db) is True
    dst_db.write_bytes(b"\x00" * 100)
    assert is_stale(src_db, dst_db) is True
    dst_db.write_bytes(b"\x00" * (PAGE_SZ + 7))
    assert is_stale(src_db, dst_db) is True

    # 4. sync_one_database rejects path traversal
    with pytest.raises(ValueError):
        sync_one_database("../escape.db", tmp_path, tmp_path / "dec", key.hex())
    with pytest.raises(ValueError):
        sync_one_database("/abs/db.db", tmp_path, tmp_path / "dec", key.hex())

    # 5. sync_database_file fails if checkpoint_wal fails & redacts paths in error
    plain_src = tmp_path / "s" / "secret_dir" / "c.db"
    plain_src.parent.mkdir(parents=True)
    plain_src.write_bytes(b"\x00" * PAGE_SZ)
    wal_src = Path(str(plain_src) + "-wal")
    wal_src.write_bytes(b"BAD!" + b"\x00" * 40)
    ent = DatabaseEntry(
        rel_path="secret_dir/c.db",
        abs_path=plain_src,
        category=DatabaseCategory.CORE_CONTACT,
        is_encrypted=True,
        has_wal=True,
        wal_size=wal_src.stat().st_size,
        mtime=plain_src.stat().st_mtime,
        wal_mtime=wal_src.stat().st_mtime,
    )
    res_fail = sync_database_file(ent, tmp_path / "out" / "c.db", key, max_retries=1)
    assert res_fail.status == SyncStatus.FAILED
    assert str(plain_src.parent) not in (res_fail.error or "")

    # 6. SyncManager.load_keys skips _-prefixed keys and invalid entries cleanly
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "_image_xor_key": 171,
                "bad/entry.db": "not_hex",
                "good/entry.db": {"enc_key": key.hex()},
            }
        ),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)
    cfg = WeChatConfig(
        db_dir=tmp_path / "db",
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=tmp_path / "dec",
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_test_user",
        sqlcipher_bin=None,
    )
    loaded = SyncManager(cfg).load_keys()
    assert loaded == {"good/entry.db": key.hex()}

    # 7. Symlinked WAL rejected by parse_committed_wal_frames and treated as stale by is_stale
    real_wal = tmp_path / "real.wal"
    real_wal.write_bytes(_build_wal_bytes([(1, 1, b"Z" * PAGE_SZ)]))
    sym_wal = tmp_path / "sym.db-wal"
    sym_wal.symlink_to(real_wal)
    with pytest.raises(ValueError, match="symlink"):
        parse_committed_wal_frames(sym_wal)

    sym_src_db = tmp_path / "sym_target.db"
    sym_src_db.write_bytes(b"\x00" * PAGE_SZ)
    ok_dst = tmp_path / "ok_dst.db"
    ok_dst.write_bytes(b"\x00" * PAGE_SZ)
    sym_src_wal = Path(str(sym_src_db) + "-wal")
    sym_src_wal.symlink_to(real_wal)
    assert is_stale(sym_src_db, ok_dst) is True


def test_concurrent_sync_same_destination_target_lock(tmp_path: Path):
    key = b"\x88" * 32
    src_db = tmp_path / "src" / "msg.db"
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'concurrent');",
        output_path=src_db,
    )
    dst_db = tmp_path / "dec" / "msg.db"
    entry = DatabaseEntry(
        rel_path="msg.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_MESSAGE,
        is_encrypted=True,
        has_wal=False,
        wal_size=0,
        mtime=src_db.stat().st_mtime,
        wal_mtime=0.0,
    )

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [
            pool.submit(sync_database_file, entry, dst_db, key, force=(i % 2 == 0))
            for i in range(6)
        ]
        results = [f.result() for f in futures]

    assert all(r.status in (SyncStatus.SYNCED, SyncStatus.UP_TO_DATE) for r in results)
    assert dst_db.is_file()
    if sys.platform != "win32":
        assert Path(str(dst_db) + ".syncstate.json").stat().st_mode & 0o777 == 0o600
    with contextlib.closing(sqlite3.connect(f"{dst_db.resolve().as_uri()}?mode=ro", uri=True)) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        assert conn.execute("SELECT v FROM t;").fetchall() == [("concurrent",)]
    assert list(dst_db.parent.glob(".wxmcp_sync_*")) == []
