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

"""Performance, lazy TEMP VIEW, >10-shard overflow, full-history search, cached OCR, and FTS chat tests."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from wechat_mcp.config import WeChatConfig
from wechat_mcp.crypto.sync import (
    DatabaseCategory,
    SyncManager,
    sync_all_databases,
)
from wechat_mcp.db.multimodal_index import MultimodalIndex, VisionOCRBackend
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import ShardManager, md5_table


def _create_msg_table(db: sqlite3.Connection, tname: str) -> None:
    db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS "{tname}"(
            local_id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            local_type INTEGER,
            sort_seq INTEGER,
            real_sender_id INTEGER,
            create_time INTEGER,
            status INTEGER,
            source TEXT,
            message_content TEXT,
            compress_content BLOB,
            WCDB_CT_message_content INTEGER,
            WCDB_CT_source INTEGER
        );
        """
    )


def test_parallel_sync_determinism_filtered_total_and_fresh_sync(tmp_path: Path, monkeypatch):
    key = b"\x33" * 32
    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    rels = [
        "auxiliary/extra.db",
        "message/message_1.db",
        "message/message_0.db",
        "contact/contact.db",
        "session/session.db",
        "message/media_0.db",
    ]
    for rel in rels:
        generate_synthetic_encrypted_db(
            key,
            sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
            output_path=db_dir / rel,
        )

    keys_file = tmp_path / "keys.json"
    keys_payload = {rel: {"enc_key": key.hex()} for rel in rels if rel != "auxiliary/extra.db"}
    keys_file.write_text(json.dumps(keys_payload), encoding="utf-8")
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_test_sync",
        sqlcipher_bin=None,
    )
    mgr = SyncManager(cfg)

    # Reverse delays to prove priority order is preserved even when slower tasks finish later
    from wechat_mcp.crypto import sync as sync_mod

    orig_sync_file = sync_mod.sync_database_file

    def staggered_sync(entry, dst_path, k, sqlcipher_bin=None, force=False, max_retries=3):
        if entry.category == DatabaseCategory.CORE_SESSION:
            time.sleep(0.03)
        return orig_sync_file(entry, dst_path, k, sqlcipher_bin, force=force, max_retries=max_retries)

    with patch("wechat_mcp.crypto.sync.sync_database_file", side_effect=staggered_sync):
        summary = mgr.sync_all()

    assert summary.total == 6
    assert summary.synced == 5
    assert summary.skipped == 1
    assert [r.rel_path for r in summary.results] == [
        "session/session.db",
        "contact/contact.db",
        "message/message_0.db",
        "message/message_1.db",
        "message/media_0.db",
        "auxiliary/extra.db",
    ]

    # Filtered sync reports total ONLY over filtered entries
    filtered = mgr.sync_all(categories=[DatabaseCategory.CORE_MESSAGE])
    assert filtered.total == 2
    assert [r.rel_path for r in filtered.results] == [
        "message/message_0.db",
        "message/message_1.db",
    ]

    # sync_all_databases parallel path
    dec_dir2 = tmp_path / "decrypted2"
    plain_summary = sync_all_databases(db_dir, dec_dir2, keys_payload)
    assert plain_summary["synced"] == 5
    assert plain_summary["skipped"] == 1

    # fresh_sync works even when time.monotonic() is small (< max_age_seconds) and throttles repeat
    dec_dir3 = tmp_path / "decrypted3"
    cfg3 = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir3,
        decoded_image_dir=tmp_path / "decoded3",
        runtime_dir=tmp_path / "runtime3",
        wxid="wxid_test_sync",
        sqlcipher_bin=None,
    )
    mgr3 = SyncManager(cfg3)
    clock = [5.0]
    monkeypatch.setattr(sync_mod.time, "monotonic", lambda: clock[0])
    assert mgr3.fresh_sync(max_age_seconds=30.0) is True
    clock[0] = 10.0
    assert mgr3.fresh_sync(max_age_seconds=30.0) is False


def test_lazy_temp_views_with_500_tables(tmp_path: Path):
    msg_dir = tmp_path / "message"
    msg_dir.mkdir(parents=True)
    with sqlite3.connect(msg_dir / "message_0.db") as db:
        for i in range(500):
            tname = md5_table(f"wxid_test_user_{i:04d}")
            _create_msg_table(db, tname)
            db.execute(
                f'INSERT INTO "{tname}" VALUES(1, {i + 1}, 1, 1, 1, 1710000000, 2, "", ?, NULL, 0, 0);',
                (f"msg-{i}",),
            )
        db.commit()

    mgr = ShardManager(msg_dir)
    conn = mgr.get_connection()
    # >32 tables: ZERO TEMP VIEWs created eagerly at connect time
    views_before = conn.execute(
        "SELECT COUNT(*) FROM sqlite_temp_master WHERE type='view';"
    ).fetchone()[0]
    assert views_before == 0
    assert len(mgr.list_chat_tables()) == 500

    # Querying one conversation materializes ONLY that conversation's views
    target_tname = md5_table("wxid_test_user_0042")
    assert mgr.table_exists(target_tname) is True
    rows = conn.execute(f'SELECT message_content, _shard FROM "v_{target_tname}";').fetchall()
    assert len(rows) == 1
    assert rows[0][0] == "msg-42"

    views_after = conn.execute(
        "SELECT COUNT(*) FROM sqlite_temp_master WHERE type='view';"
    ).fetchone()[0]
    assert views_after == 2  # v_{tname} and {tname}
    mgr.close()


def test_overflow_shards_12_shards_end_to_end(tmp_path: Path):
    db_root = tmp_path / "db_storage"
    msg_dir = db_root / "message"
    contact_dir = db_root / "contact"
    msg_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Overflow', 'Alice');")
        cdb.commit()

    target_user = "wxid_alice"
    target_table = md5_table(target_user)
    overflow_only_user = "wxid_bob"
    overflow_only_table = md5_table(overflow_only_user)

    for i in range(12):
        with sqlite3.connect(msg_dir / f"message_{i}.db") as db:
            db.execute("CREATE TABLE TimeStamp(timestamp INT);")
            db.execute(f"INSERT INTO TimeStamp VALUES({1700000000 + i * 1000});")
            db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
            _create_msg_table(db, target_table)
            ltype = 3 if i == 11 else 1
            db.execute(
                f'INSERT INTO "{target_table}" VALUES(1, ?, ?, 1, 1, ?, 2, "", ?, NULL, 0, 0);',
                (1000 + i, ltype, 1700000000 + i * 1000, f"payload-shard-{i}"),
            )
            if i == 11:
                _create_msg_table(db, overflow_only_table)
                db.execute(
                    f'INSERT INTO "{overflow_only_table}" VALUES(1, 2011, 1, 1, 1, 1700099999, 2, "", "only-in-shard-11", NULL, 0, 0);'
                )
            db.commit()

    reader = HistoryReader(db_root)
    conn = reader.shards.get_connection()
    assert conn is not None
    assert len(reader.shards._overflow_shards) >= 1
    assert reader.shards._overflow_shards[0].name == "message_11.db"

    overflow_conns = list(reader.shards.iter_overflow_connections())
    assert len(overflow_conns) == 1
    assert overflow_conns[0][0] == "shard_11"

    all_conns = list(reader.shards.iter_shard_connections())
    assert len(all_conns) == 12

    # Backwards-compatible attached table list vs full list
    assert overflow_only_table not in reader.shards.list_chat_tables()
    assert overflow_only_table in reader.shards.list_all_chat_tables()

    stats = reader.get_stats()
    assert stats["shard_count"] == 12
    assert stats["messages"] == 13
    assert stats["to"] == 1700011000

    # get_messages spans shard 0..11
    msgs = reader.get_messages(target_user, limit=50)
    assert msgs["total"] == 12
    assert msgs["count"] == 12
    assert any(m["shard"] == "shard_11" and m["sender"] == "Alice Overflow" for m in msgs["messages"])

    # Overflow-only table accessible in get_messages, search_messages, get_message_by_server_id, iter_media_messages
    only_msgs = reader.get_messages(overflow_only_user, limit=10)
    assert only_msgs["total"] == 1
    assert only_msgs["messages"][0]["content"] == "only-in-shard-11"

    hits = reader.search_messages("only-in-shard-11", limit=10)
    assert len(hits) == 1
    assert hits[0]["shard"] == "shard_11"

    by_sid = reader.get_message_by_server_id(overflow_only_user, 2011)
    assert by_sid is not None
    assert by_sid["content"] == "only-in-shard-11"

    media = reader.iter_media_messages(session=target_user, limit=20)
    assert any(m["server_id"] == 1011 and m["shard"] == "shard_11" for m in media)

    # list_chats fallback includes overflow-only table when session.db is absent
    chats = reader.list_chats(limit=20)
    assert any(c["username"] == overflow_only_table for c in chats)

    # Closing releases all pooled + overflow handles cleanly without FD leaks
    baseline_fds = len(os.listdir("/dev/fd")) if sys.platform != "win32" else 0
    reader.shards.close()
    assert len(reader.shards._overflow_conns) == 0
    assert len(reader.shards._shard_conns) == 0
    # Re-open and close once more to verify zero descriptor drift
    reader.get_stats()
    reader.shards.close()
    if sys.platform != "win32":
        after_fds = len(os.listdir("/dev/fd"))
        assert after_fds <= baseline_fds


def test_search_messages_finds_matches_past_row_500(tmp_path: Path):
    db_root = tmp_path / "db_storage"
    msg_dir = db_root / "message"
    msg_dir.mkdir(parents=True)

    user = "wxid_alice"
    tname = md5_table(user)
    with sqlite3.connect(msg_dir / "message_0.db") as db:
        _create_msg_table(db, tname)
        rows = []
        # Insert 1200 rows: oldest rows (create_time=1000..1004) contain the needle,
        # while newest 1195 rows do not!
        for i in range(1200):
            ts = 1000 + i
            text = "deep archive needle token" if i < 5 else f"ordinary chatter {i}"
            rows.append((i + 1, i + 1, 1, i + 1, 1, ts, 2, "", text, None, 0, 0))
        db.executemany(
            f'INSERT INTO "{tname}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
            rows,
        )
        db.commit()

    reader = HistoryReader(db_root)
    # Default full scan finds all 5 matches past row 500
    hits = reader.search_messages("needle token", limit=10, session=user)
    assert len(hits) == 5
    assert all(h["create_time"] < 1005 for h in hits)

    # Explicit bounded scan stops at 100 newest rows
    bounded = reader.search_messages("needle token", limit=10, session=user, max_scan_per_chat=100)
    assert bounded == []
    reader.shards.close()


@pytest.mark.skipif(sys.platform == "win32", reason="macOS Vision OCR requires POSIX uid/permissions")
def test_vision_ocr_cached_compile_and_fallback(tmp_path: Path, monkeypatch):
    # 1. available() on blank/read-only HOME must write ZERO files
    blank_home = tmp_path / "blank_home"
    blank_home.mkdir()
    monkeypatch.setenv("HOME", str(blank_home))
    fake_swift = tmp_path / "swift"
    fake_swift.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_swift.chmod(0o755)
    backend = VisionOCRBackend(swift_bin=str(fake_swift))
    with patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"):
        assert backend.available() is True
    assert list(blank_home.iterdir()) == []

    # 2. Mocked swiftc compiles once to cache dir and reuses binary on 2nd extract_batch
    img = tmp_path / "pic.png"
    img.write_bytes(b"PNG")
    cache_dir = tmp_path / "cache"
    fake_swiftc = tmp_path / "swiftc"
    fake_swiftc.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_swiftc.chmod(0o755)

    compile_calls = []
    run_calls = []

    def fake_run(argv, **kwargs):
        if argv[0] == str(fake_swiftc):
            compile_calls.append(argv)
            out_path = Path(argv[argv.index("-o") + 1])
            out_path.write_text("#!/bin/sh\n", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        run_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({str(img): "CACHED OK"}), stderr="")

    cached_backend = VisionOCRBackend(
        swift_bin=str(fake_swift),
        cache_dir=cache_dir,
        swiftc_bin=str(fake_swiftc),
    )
    with (
        patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"),
        patch("wechat_mcp.db.multimodal_index.subprocess.run", side_effect=fake_run),
    ):
        assert cached_backend.extract_batch([img]) == {str(img): "CACHED OK"}
        assert cached_backend.extract_batch([img]) == {str(img): "CACHED OK"}

    assert len(compile_calls) == 1
    assert len(run_calls) == 2
    assert run_calls[0][0].startswith(str(cache_dir / "vision-ocr-"))
    assert run_calls[1][0] == run_calls[0][0]

    # 3. Compile failure falls back seamlessly to swift -
    fallback_cache = tmp_path / "fallback_cache"
    fallback_calls = []

    def failing_compile_run(argv, **kwargs):
        if argv[0] == str(fake_swiftc):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="compile error")
        fallback_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({str(img): "SWIFT FALLBACK"}), stderr="")

    fb_backend = VisionOCRBackend(
        swift_bin=str(fake_swift),
        cache_dir=fallback_cache,
        swiftc_bin=str(fake_swiftc),
    )
    with (
        patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"),
        patch("wechat_mcp.db.multimodal_index.subprocess.run", side_effect=failing_compile_run),
    ):
        assert fb_backend.extract_batch([img]) == {str(img): "SWIFT FALLBACK"}

    assert len(fallback_calls) == 1
    assert fallback_calls[0][:2] == [str(fake_swift), "-"]


def test_multimodal_index_chats_incremental_cursor(tmp_path: Path):
    db_root = tmp_path / "db_storage"
    msg_dir = db_root / "message"
    session_dir = db_root / "session"
    contact_dir = db_root / "contact"
    msg_dir.mkdir(parents=True)
    session_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Team', 'Alice');")
        cdb.commit()

    with sqlite3.connect(session_dir / "session.db") as sdb:
        sdb.execute(
            "CREATE TABLE SessionTable(username TEXT, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);"
        )
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'hi', 1710000100, 'wxid_alice');")
        sdb.commit()

    tname = md5_table("wxid_alice")
    msg_db_path = msg_dir / "message_0.db"
    with sqlite3.connect(msg_db_path) as mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
        _create_msg_table(mdb, tname)
        mdb.execute(
            f'INSERT INTO "{tname}" VALUES(1, 501, 1, 1, 1, 1710000100, 2, "", "Quarterly roadmap planning", NULL, 0, 0);'
        )
        mdb.execute(
            f'INSERT INTO "{tname}" VALUES(2, 502, 1, 2, 1, 1710000200, 2, "", "项目复盘会议纪要", NULL, 0, 0);'
        )
        mdb.commit()

    reader = HistoryReader(db_root)
    idx = MultimodalIndex(tmp_path)

    # First run indexes both messages and records high-water cursor
    r1 = idx.index_chats(reader)
    assert r1["status"] == "ok"
    assert r1["scanned"] == 2
    assert r1["indexed"] == 2
    assert idx.stats()["by_kind"] == {"chat": 2}

    # Searchable via FTS5 trigram and 2-char CJK query
    assert idx.search("roadmap", kind="chat", session="wxid_alice")["total"] == 1
    assert idx.search("复盘", kind="chat")["total"] == 1

    # Second run without new messages scans 0 rows
    r2 = idx.index_chats(reader)
    assert r2["scanned"] == 0
    assert r2["indexed"] == 0

    # Append 2 new messages: one at same timestamp (local_id=3), one later (local_id=4)
    with sqlite3.connect(msg_db_path) as mdb:
        mdb.execute(
            f'INSERT INTO "{tname}" VALUES(3, 503, 1, 3, 1, 1710000200, 2, "", "Same-second follow up item", NULL, 0, 0);'
        )
        mdb.execute(
            f'INSERT INTO "{tname}" VALUES(4, 504, 1, 4, 1, 1710000300, 2, "", "Later deployment signoff", NULL, 0, 0);'
        )
        mdb.commit()

    r3 = idx.index_chats(reader)
    assert r3["scanned"] == 2
    assert r3["indexed"] == 2
    assert idx.stats()["by_kind"] == {"chat": 4}
    assert idx.search("signoff", kind="chat")["total"] == 1

    reader.shards.close()


@pytest.mark.skipif(sys.platform == "win32", reason="macOS Vision OCR requires POSIX uid/permissions")
def test_vision_ocr_rejects_symlinks_and_nonzero_exit_fallback(tmp_path: Path):
    img1 = tmp_path / "img1.png"
    img2 = tmp_path / "img2.png"
    img1.write_bytes(b"PNG1")
    img2.write_bytes(b"PNG2")

    fake_swift = tmp_path / "swift"
    fake_swift.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_swift.chmod(0o755)
    fake_swiftc = tmp_path / "swiftc"
    fake_swiftc.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_swiftc.chmod(0o755)

    # 1. Symlinked cache_dir must be rejected without touching target directory
    real_target_dir = tmp_path / "real_target_dir"
    real_target_dir.mkdir()
    sym_cache_dir = tmp_path / "sym_cache_dir"
    sym_cache_dir.symlink_to(real_target_dir)

    seen_calls = []

    def track_calls(argv, **kwargs):
        seen_calls.append(argv)
        if argv[0] == str(fake_swift):
            payload = {p: "FALLBACK_SYM_DIR" for p in argv[2:]}
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")
        raise AssertionError(f"Unexpected invocation: {argv}")

    b_sym_dir = VisionOCRBackend(
        swift_bin=str(fake_swift),
        cache_dir=sym_cache_dir,
        swiftc_bin=str(fake_swiftc),
    )
    with (
        patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"),
        patch("wechat_mcp.db.multimodal_index.subprocess.run", side_effect=track_calls),
    ):
        assert b_sym_dir.extract_batch([img1]) == {str(img1): "FALLBACK_SYM_DIR"}
    assert list(real_target_dir.iterdir()) == []
    assert seen_calls[0][:2] == [str(fake_swift), "-"]

    # 2. Symlinked cached binary inside real cache_dir must be rejected
    real_cache = tmp_path / "real_cache"
    real_cache.mkdir()
    evil_bin = tmp_path / "evil_bin"
    evil_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    evil_bin.chmod(0o755)

    b_sym_bin = VisionOCRBackend(
        swift_bin=str(fake_swift),
        cache_dir=real_cache,
        swiftc_bin=str(fake_swiftc),
    )
    sym_target = b_sym_bin._cache_binary_path()
    sym_target.symlink_to(evil_bin)

    seen_calls.clear()
    with (
        patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"),
        patch("wechat_mcp.db.multimodal_index.subprocess.run", side_effect=track_calls),
    ):
        assert b_sym_bin.extract_batch([img1]) == {str(img1): "FALLBACK_SYM_DIR"}
    assert sym_target.is_symlink()
    assert seen_calls[0][:2] == [str(fake_swift), "-"]

    # 3. Non-zero exit from compiled binary invalidates/unlinks it and falls back cleanly
    runtime_cache = tmp_path / "runtime_cache"
    b_exit = VisionOCRBackend(
        swift_bin=str(fake_swift),
        batch_size=1,
        cache_dir=runtime_cache,
        swiftc_bin=str(fake_swiftc),
    )
    cached_path = b_exit._cache_binary_path()
    runtime_invocations = []

    def compiled_nonzero_then_swift(argv, **kwargs):
        runtime_invocations.append(argv)
        if argv[0] == str(fake_swiftc):
            out_bin = Path(argv[argv.index("-o") + 1])
            out_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if argv[0] == str(cached_path):
            return subprocess.CompletedProcess(argv, 134, stdout="", stderr="dyld crash")
        assert argv[:2] == [str(fake_swift), "-"]
        payload = {p: f"OK:{Path(p).name}" for p in argv[2:]}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(payload), stderr="")

    with (
        patch("wechat_mcp.db.multimodal_index.sys.platform", "darwin"),
        patch("wechat_mcp.db.multimodal_index.subprocess.run", side_effect=compiled_nonzero_then_swift),
    ):
        res = b_exit.extract_batch([img1, img2])

    assert res == {str(img1): "OK:img1.png", str(img2): "OK:img2.png"}
    assert not cached_path.exists()
    # Compiled binary attempted once, then both chunks ran via swift -
    assert sum(1 for a in runtime_invocations if a[0] == str(cached_path)) == 1
    assert sum(1 for a in runtime_invocations if a[:2] == [str(fake_swift), "-"]) == 2


def test_multimodal_index_chats_partial_limit_and_overflow_shards(tmp_path: Path):
    db_root = tmp_path / "db_storage"
    msg_dir = db_root / "message"
    msg_dir.mkdir(parents=True)

    user = "wxid_alice"
    tname = md5_table(user)
    for i in range(12):
        with sqlite3.connect(msg_dir / f"message_{i}.db") as mdb:
            mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
            if i == 0:
                _create_msg_table(mdb, tname)
                mdb.execute(
                    f'INSERT INTO "{tname}" VALUES(1, 100, 1, 1, 1, 100, 2, "", "attached-t100", NULL, 0, 0);'
                )
                mdb.execute(
                    f'INSERT INTO "{tname}" VALUES(2, 300, 1, 2, 1, 300, 2, "", "attached-t300", NULL, 0, 0);'
                )
            elif i == 11:
                _create_msg_table(mdb, tname)
                mdb.execute(
                    f'INSERT INTO "{tname}" VALUES(1, 200, 1, 1, 1, 200, 2, "", "overflow-t200", NULL, 0, 0);'
                )
                mdb.execute(
                    f'INSERT INTO "{tname}" VALUES(2, 400, 1, 2, 1, 400, 2, "", "overflow-t400", NULL, 0, 0);'
                )
            else:
                mdb.execute(f"CREATE TABLE Msg_dummy_{i}(local_id INTEGER PRIMARY KEY);")
            mdb.commit()

    reader = HistoryReader(db_root)
    idx = MultimodalIndex(tmp_path)

    # First bounded run: only earliest 2 chronological messages (t=100 attached, t=200 overflow)
    r1 = idx.index_chats(reader, session=user, limit=2, batch_size=1)
    assert r1["status"] == "ok"
    assert r1["scanned"] == 2
    assert r1["indexed"] == 2
    assert idx.search("t100", kind="chat")["total"] == 1
    assert idx.search("t200", kind="chat")["total"] == 1
    assert idx.search("t300", kind="chat")["total"] == 0

    # Second run resumes cleanly from cursor (200, 1) and indexes remaining 2 (t=300, t=400)
    r2 = idx.index_chats(reader, session=user, batch_size=1)
    assert r2["scanned"] == 2
    assert r2["indexed"] == 2
    assert idx.stats()["by_kind"] == {"chat": 4}
    assert idx.search("t300", kind="chat")["total"] == 1
    assert idx.search("t400", kind="chat")["total"] == 1

    # Respects monkeypatched decompress_content in search_messages for plain str rows
    with patch("wechat_mcp.db.reader.decompress_content", return_value="PATCHED_DECOMP"):
        patched_hits = reader.search_messages("PATCHED_DECOMP", session=user, limit=10)
    assert len(patched_hits) == 4

    reader.shards.close()
