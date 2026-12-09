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

"""Tests for continuous kqueue sync, pre-query auto-freshness, and stale handle invalidation."""
from __future__ import annotations

import contextlib
import json
import sys
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import List, Tuple
from unittest.mock import patch

from click.testing import CliRunner
import pytest

from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from tests.test_wal_replay import _build_wal_bytes, _make_plain_wal_pages
from wechat_mcp.cli import main
from wechat_mcp.config import WeChatConfig
from wechat_mcp.crypto.decrypt import SALT_SZ, derive_mac_key, encrypt_database, encrypt_page
from wechat_mcp.crypto.sync import (
    CORE_QUERY_CATEGORIES,
    DatabaseCatalog,
    DatabaseCategory,
    DatabaseEntry,
    SyncManager,
    SyncStatus,
    SyncSummary,
    is_stale,
    run_sync_watch,
    sync_database_file,
    write_sync_status_file,
)
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.mcp.server import create_mcp_server
from wechat_mcp.watcher.kqueue import VnodeWatch


def _seed_decrypted_snapshot(
    root: Path,
    *,
    session: str,
    contact_nick: str,
    messages: List[Tuple[int, int, str]],
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "contact").mkdir(exist_ok=True)
    (root / "session").mkdir(exist_ok=True)
    (root / "message").mkdir(exist_ok=True)

    with contextlib.closing(sqlite3.connect(root / "contact" / "contact.db")) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS contact("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, nick_name TEXT, remark TEXT, alias TEXT);"
        )
        db.execute(
            "INSERT OR REPLACE INTO contact(username, nick_name, remark, alias) "
            "VALUES('wxid_rt_alice', ?, 'RT Alice', 'rt_alice');",
            (contact_nick,),
        )
        db.execute(
            "INSERT OR REPLACE INTO contact(username, nick_name, remark, alias) VALUES(?, 'RT Group', '', '');",
            (session,),
        )
        db.commit()

    last_ts = max(ts for _, ts, _ in messages)
    with contextlib.closing(sqlite3.connect(root / "session" / "session.db")) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS SessionTable("
            "username TEXT PRIMARY KEY, unread_count INT, summary TEXT, last_timestamp INT);"
        )
        db.execute(
            "INSERT OR REPLACE INTO SessionTable VALUES(?, 1, ?, ?);",
            (session, messages[-1][2], last_ts),
        )
        db.commit()

    tname = md5_table(session)
    with contextlib.closing(sqlite3.connect(root / "message" / "message_0.db")) as db:
        db.execute("CREATE TABLE IF NOT EXISTS Name2Id(row_id INT, user_name TEXT);")
        db.execute("INSERT OR IGNORE INTO Name2Id VALUES(1, 'wxid_rt_alice');")
        db.execute("CREATE TABLE IF NOT EXISTS TimeStamp(timestamp INT);")
        db.execute("DELETE FROM TimeStamp;")
        db.execute("INSERT INTO TimeStamp VALUES(?);", (last_ts,))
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
        for sid, ts, body in messages:
            db.execute(
                f'INSERT INTO "{tname}" VALUES(NULL, ?, 1, ?, 1, ?, 2, "", ?, NULL, 0, 0);',
                (sid, ts, ts, body),
            )
        db.commit()


@pytest.mark.skipif(sys.platform == "win32", reason="kqueue EVFILT_VNODE watcher is macOS/BSD-only")
def test_vnode_watch_wechat4_subdirectories_and_flat_compat(tmp_path: Path):
    db_storage = tmp_path / "db_storage"
    for sub in ("message", "session", "contact"):
        (db_storage / sub).mkdir(parents=True)
    msg_wal = db_storage / "message" / "message_0.db-wal"
    sess_wal = db_storage / "session" / "session.db-wal"
    msg_wal.write_bytes(b"initial")
    sess_wal.write_bytes(b"initial")

    watcher = VnodeWatch(db_storage, debounce_interval_ms=20.0, auto_rescan=True)
    try:
        assert msg_wal.resolve() in watcher.handles
        assert sess_wal.resolve() in watcher.handles
        assert (db_storage / "message").resolve() in watcher._watched_dirs

        # Appending to a nested WeChat 4.x WAL triggers changed=True on wait()
        if watcher._queue is not None:
            def _writer():
                time.sleep(0.05)
                with open(msg_wal, "ab") as fh:
                    fh.write(b"-new-frame")

            t = threading.Thread(target=_writer, daemon=True)
            t.start()
            assert watcher.wait(timeout=2.0) is True
            t.join(timeout=1.0)
    finally:
        watcher.close()

    # Cap guard prevents EMFILE crash and keeps _watched_dirs consistent with armed watches
    capped = VnodeWatch(db_storage, max_watches=2, auto_rescan=True)
    try:
        assert len(capped.watches) <= 2
        assert capped._watched_dirs.issubset(capped.watches.keys())
    finally:
        capped.close()

    # Flat layout continues to work
    flat_dir = tmp_path / "flat"
    flat_dir.mkdir()
    flat_wal = flat_dir / "message_0.db-wal"
    flat_wal.write_bytes(b"flat")
    flat_w = VnodeWatch(flat_dir, auto_rescan=True)
    try:
        assert flat_wal.resolve() in flat_w.handles
    finally:
        flat_w.close()


def test_catalog_classifies_core_vs_auxiliary_and_full_sync_keeps_all(tmp_path: Path):
    key = b"\x21" * 32
    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    rels = [
        "session/session.db",
        "contact/contact.db",
        "message/message_0.db",
        "message/message_fts.db",
        "message/message_resource.db",
    ]
    for rel in rels:
        generate_synthetic_encrypted_db(
            key,
            sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
            output_path=db_dir / rel,
        )

    entries = DatabaseCatalog(db_dir).scan()
    assert entries["session/session.db"].category == DatabaseCategory.CORE_SESSION
    assert entries["contact/contact.db"].category == DatabaseCategory.CORE_CONTACT
    assert entries["message/message_0.db"].category == DatabaseCategory.CORE_MESSAGE
    assert entries["message/message_fts.db"].category == DatabaseCategory.AUXILIARY
    assert entries["message/message_resource.db"].category == DatabaseCategory.AUXILIARY

    keys_file = tmp_path / "keys.json"
    keys_file.write_text(json.dumps({rel: {"enc_key": key.hex()} for rel in rels}), encoding="utf-8")
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_rt_cat",
    )
    mgr = SyncManager(cfg)

    core_summary = mgr.sync_all(categories=list(CORE_QUERY_CATEGORIES))
    assert core_summary.total == 3
    assert core_summary.synced == 3
    assert (dec_dir / "message" / "message_0.db").is_file()
    assert not (dec_dir / "message" / "message_fts.db").exists()

    full_summary = mgr.sync_all()
    assert full_summary.total == 5
    assert (dec_dir / "message" / "message_fts.db").is_file()
    assert (dec_dir / "message" / "message_resource.db").is_file()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX atomic os.replace over an open SQLite reader FD; Windows generation-swap lands in PR 2",
)
def test_reader_shard_manager_and_sender_auto_invalidate_on_replace(tmp_path: Path):
    live_dir = tmp_path / "decrypted"
    stage_dir = tmp_path / "stage"
    session_id = "rt_group@chatroom"

    _seed_decrypted_snapshot(
        live_dir,
        session=session_id,
        contact_nick="Alice v1",
        messages=[(101, 1730000100, "hello v1")],
    )
    reader = HistoryReader(live_dir)

    m1 = reader.get_messages(session_id, limit=10)
    assert [m["content"] for m in m1["messages"]] == ["hello v1"]
    assert m1["messages"][0]["sender"] == "RT Alice"
    assert reader.list_contacts(query="Alice v1")[0]["nick_name"] == "Alice v1"
    assert reader.list_chats(limit=10)[0]["last_timestamp"] == 1730000100

    # Replace decrypted DBs externally via realistic wall-clock atomic os.replace
    time.sleep(0.02)
    extra_msgs = [(101 + i, 1730000100 + i * 10, f"hello v2 #{i}") for i in range(20)]
    _seed_decrypted_snapshot(
        stage_dir,
        session=session_id,
        contact_nick="Alice v2",
        messages=extra_msgs,
    )
    for rel in ("contact/contact.db", "session/session.db", "message/message_0.db"):
        src = stage_dir / rel
        dst = live_dir / rel
        os.replace(src, dst)

    # P0-1 regression: fingerprint stat check must run per query, NOT per row!
    stat_calls = 0
    orig_compute = reader.sender._compute_source_state

    def _counted_compute():
        nonlocal stat_calls
        stat_calls += 1
        return orig_compute()

    reader.sender._compute_source_state = _counted_compute  # type: ignore[method-assign]
    # No explicit reader.refresh() needed: new 20 rows & contact display metadata appear automatically
    m2 = reader.get_messages(session_id, limit=50)
    assert len(m2["messages"]) == 20
    assert m2["messages"][-1]["content"] == "hello v2 #19"
    assert stat_calls <= 2, f"Expected O(1) stat checks per query, got {stat_calls}"
    assert reader.list_contacts(query="Alice v2")[0]["nick_name"] == "Alice v2"
    assert reader.list_chats(limit=10)[0]["last_timestamp"] == 1730000290


def test_sync_core_if_stale_fast_path_and_key_mismatch_backoff(tmp_path: Path, monkeypatch):
    key = b"\x44" * 32
    wrong_key = b"\x99" * 32
    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"

    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
        output_path=db_dir / "session" / "session.db",
    )
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
        output_path=db_dir / "message" / "message_0.db",
    )

    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "session/session.db": {"enc_key": key.hex()},
                "message/message_0.db": {"enc_key": wrong_key.hex()},
            }
        ),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_rt_backoff",
    )
    mgr = SyncManager(cfg)

    calls: List[str] = []
    from wechat_mcp.crypto import sync as sync_mod

    orig_sync_file = sync_mod.sync_database_file

    def tracked_sync(entry, dst_path, k, sqlcipher_bin=None, force=False, max_retries=3):
        calls.append(entry.rel_path)
        return orig_sync_file(entry, dst_path, k, sqlcipher_bin, force=force, max_retries=1)

    with patch("wechat_mcp.crypto.sync.sync_database_file", side_effect=tracked_sync):
        first = mgr.sync_core_if_stale(min_interval_seconds=0.0, failure_cooldown_seconds=30.0)
        assert first is not None
        assert first.synced == 1
        assert first.failed == 1
        assert sorted(calls) == ["message/message_0.db", "session/session.db"]

        # Touch message_0.db at wall-clock now; cooldown must prevent repeated retries
        time.sleep(0.02)
        (db_dir / "message" / "message_0.db").touch()
        calls.clear()

        second = mgr.sync_core_if_stale(min_interval_seconds=0.0, failure_cooldown_seconds=30.0)
        assert second is not None
        assert second.up_to_date == 1
        assert second.failed == 1
        assert calls == []

        # Updating keys.json immediately clears the cooldown on next query
        time.sleep(0.02)
        keys_file.write_text(
            json.dumps(
                {
                    "session/session.db": {"enc_key": key.hex()},
                    "message/message_0.db": {"enc_key": key.hex()},
                }
            ),
            encoding="utf-8",
        )
        keys_file.chmod(0o600)

        third = mgr.sync_core_if_stale(min_interval_seconds=0.0, failure_cooldown_seconds=30.0)
        assert third is not None
        assert third.synced == 1
        assert third.failed == 0
        assert calls == ["message/message_0.db"]

        # Subsequent call sees up-to-date via fast path without calling sync_database_file
        calls.clear()
        fourth = mgr.sync_core_if_stale(min_interval_seconds=0.0, failure_cooldown_seconds=30.0)
        assert fourth is not None
        assert fourth.up_to_date == 2
        assert calls == []


def test_mcp_server_pre_query_auto_sync_and_explicit_sync_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    key = b"\x55" * 32
    salt = b"\x24" * SALT_SZ
    session_id = "wxid_rt_peer"
    tname = md5_table(session_id)

    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    for sub in ("session", "contact", "message"):
        (db_dir / sub).mkdir(parents=True)

    # Encrypted contact + session DBs
    generate_synthetic_encrypted_db(
        key,
        sql_script=(
            "CREATE TABLE contact(username TEXT PRIMARY KEY, nick_name TEXT, remark TEXT, alias TEXT);"
            "INSERT INTO contact VALUES('wxid_rt_peer', 'Peer', 'Peer Remark', 'peer_alias');"
        ),
        output_path=db_dir / "contact" / "contact.db",
    )
    generate_synthetic_encrypted_db(
        key,
        sql_script=(
            "CREATE TABLE SessionTable("
            "username TEXT PRIMARY KEY, unread_count INT, summary TEXT, last_timestamp INT);"
            "INSERT INTO SessionTable VALUES('wxid_rt_peer', 1, 'msg-1', 1730001000);"
        ),
        output_path=db_dir / "session" / "session.db",
    )

    # Encrypted message_0.db + incremental WAL batch
    msg_setup_sql = f"""
        CREATE TABLE Name2Id(row_id INT, user_name TEXT);
        INSERT INTO Name2Id VALUES(1, 'wxid_rt_peer');
        CREATE TABLE TimeStamp(timestamp INT);
        INSERT INTO TimeStamp VALUES(1730001000);
        CREATE TABLE "{tname}"(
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
        INSERT INTO "{tname}" VALUES(NULL, 1, 1, 1730001000, 1, 1730001000, 2, "", 'msg-1', NULL, 0, 0);
    """
    wal_insert_sql = f"""
        INSERT INTO "{tname}" VALUES(NULL, 2, 1, 1730002000, 1, 1730002000, 2, "", 'msg-2-from-wal', NULL, 0, 0);
    """
    base_plain, wal_frames = _make_plain_wal_pages(tmp_path, [msg_setup_sql, wal_insert_sql])
    plain_base_file = tmp_path / "plain_msg0.db"
    plain_base_file.write_bytes(base_plain)
    src_msg0 = db_dir / "message" / "message_0.db"
    encrypt_database(plain_base_file, src_msg0, key, salt=salt)

    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "contact/contact.db": {"enc_key": key.hex()},
                "session/session.db": {"enc_key": key.hex()},
                "message/message_0.db": {"enc_key": key.hex()},
            }
        ),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_rt_self",
        sqlcipher_bin=None,
    )

    monkeypatch.setenv("WECHAT_MCP_AUTO_SYNC", "1")
    monkeypatch.setenv("WECHAT_MCP_AUTO_SYNC_INTERVAL", "0")
    server = create_mcp_server(config=cfg, core_only=True)

    # First read automatically syncs from encrypted db_dir -> sees msg-1 without manual refresh=True
    r1 = server.call_tool_sync("wechat_core_messages", {"session": session_id, "latest": True})
    assert [m["content"] for m in r1["messages"]] == ["msg-1"]

    # Append encrypted WAL frames for msg-2 and advance WAL mtime
    mac_key = derive_mac_key(key, salt)
    enc_frames = [
        (
            pgno,
            db_sz,
            encrypt_page(key, mac_key, pdata, pgno, salt=salt if pgno == 1 else None),
        )
        for pgno, pdata, db_sz in wal_frames
    ]
    src_wal = Path(str(src_msg0) + "-wal")
    time.sleep(0.02)
    src_wal.write_bytes(_build_wal_bytes(enc_frames))

    # Next read without refresh=True automatically increments from WAL and returns msg-2!
    r2 = server.call_tool_sync("wechat_core_messages", {"session": session_id, "latest": True})
    assert [m["content"] for m in r2["messages"]] == ["msg-1", "msg-2-from-wal"]

    # Explicit wechat_core_sync_history runs real sync and reports aggregate sync_summary
    sync_res = server.call_tool_sync("wechat_core_sync_history", {})
    assert sync_res["status"] == "synced"
    assert sync_res["sync_summary"]["total"] == 3
    assert sync_res["sync_summary"]["failed"] == 0


def test_run_sync_watch_and_cli_core_only_status_file(tmp_path: Path):
    key = b"\x66" * 32
    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    status_file = tmp_path / "runtime" / "scheduled-sync.status"

    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
        output_path=db_dir / "session" / "session.db",
    )
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
        output_path=db_dir / "message" / "message_fts.db",
    )
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "session/session.db": {"enc_key": key.hex()},
                "message/message_fts.db": {"enc_key": key.hex()},
            }
        ),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_rt_watch",
    )
    mgr = SyncManager(cfg)

    # Test live watch loop: initial -> modify source DB -> incremental/fallback wakeup -> stop
    initial_done = threading.Event()
    inc_done = threading.Event()
    stop_event = threading.Event()
    cycles: List[str] = []

    def _on_cycle(_sum, reason: str) -> None:
        cycles.append(reason)
        if reason == "initial":
            initial_done.set()
        elif reason in ("incremental", "fallback_core"):
            inc_done.set()
            stop_event.set()

    out_box: List[SyncSummary] = []

    def _runner() -> None:
        out_box.append(
            run_sync_watch(
                mgr,
                core_only=True,
                debounce_ms=50,
                fallback_interval=0.25,
                status_file=status_file,
                stop_event=stop_event,
                on_cycle=_on_cycle,
            )
        )

    th = threading.Thread(target=_runner, daemon=True)
    th.start()
    try:
        assert initial_done.wait(timeout=5.0), "Watcher did not finish initial sync"
        assert status_file.is_file()
        assert "ok (CLI exit 0)" in status_file.read_text(encoding="utf-8")

        # Update session.db while watch loop is running
        time.sleep(0.05)
        generate_synthetic_encrypted_db(
            key,
            sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(2);",
            output_path=db_dir / "session" / "session.db",
        )
        assert inc_done.wait(timeout=5.0), f"Watcher did not react; cycles={cycles}"
    finally:
        stop_event.set()
        th.join(timeout=5.0)

    assert "initial" in cycles
    assert any(c in ("incremental", "fallback_core") for c in cycles)
    assert len(out_box) == 1
    assert out_box[0].total == 1
    assert out_box[0].failed == 0
    text = status_file.read_text(encoding="utf-8")
    assert "ok (CLI exit 0)" in text
    assert "Total:      1" in text
    assert "Failed:     0" in text

    # Also test failed write status formatting
    write_sync_status_file(status_file, out_box[0], cli_exit=2)
    assert "failed (CLI exit 2)" in status_file.read_text(encoding="utf-8")

    # Test CLI one-shot --core-only --status-file
    cli_status = tmp_path / "cli-sync.status"
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "sync",
            "--core-only",
            "--db-dir",
            str(db_dir),
            "--keys",
            str(keys_file),
            "--output",
            str(dec_dir),
            "--status-file",
            str(cli_status),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Total:      1" in res.output
    assert "ok (CLI exit 0)" in cli_status.read_text(encoding="utf-8")


def test_cross_process_lock_symlink_returns_failed_and_serializes(tmp_path: Path):
    key = b"\x77" * 32
    src_db = tmp_path / "src" / "session" / "session.db"
    dst_db = tmp_path / "dec" / "session" / "session.db"
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE t(id INT); INSERT INTO t VALUES(1);",
        output_path=src_db,
    )
    st = src_db.stat()
    entry = DatabaseEntry(
        rel_path="session/session.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_SESSION,
        is_encrypted=True,
        has_wal=False,
        wal_size=0,
        mtime=st.st_mtime,
        wal_mtime=0.0,
        mtime_ns=st.st_mtime_ns,
        wal_mtime_ns=0,
    )

    # Symlinked lockfile must return SyncStatus.FAILED rather than escaping as OSError
    evil_target = tmp_path / "outside.txt"
    evil_target.write_text("keep", encoding="utf-8")
    lock_file = dst_db.parent / ".session.db.lock"
    lock_file.symlink_to(evil_target)
    res_sym = sync_database_file(entry, dst_db, key)
    assert res_sym.status == SyncStatus.FAILED
    assert "symlink" in (res_sym.error or "").lower()
    assert evil_target.read_text(encoding="utf-8") == "keep"
    lock_file.unlink()

    # Valid concurrent sync succeeds cleanly
    res_ok = sync_database_file(entry, dst_db, key)
    assert res_ok.status == SyncStatus.SYNCED


def test_is_stale_ns_and_float_fallback_and_status_file_hardening(tmp_path: Path):
    src = tmp_path / "src.db"
    dst = tmp_path / "dst.db"
    src.write_bytes(b"A" * 4096)
    time.sleep(0.02)
    dst.write_bytes(b"B" * 4096)
    src_st = src.stat()
    dst_st = dst.stat()

    # Legacy mtime_ns == 0 float fallback
    entry_float_fresh = DatabaseEntry(
        rel_path="a.db",
        abs_path=src,
        category=DatabaseCategory.AUXILIARY,
        is_encrypted=False,
        has_wal=False,
        wal_size=0,
        mtime=dst_st.st_mtime - 1.0,
        wal_mtime=0.0,
    )
    assert is_stale(entry_float_fresh, dst) is False
    entry_float_stale = DatabaseEntry(
        rel_path="a.db",
        abs_path=src,
        category=DatabaseCategory.AUXILIARY,
        is_encrypted=False,
        has_wal=False,
        wal_size=0,
        mtime=dst_st.st_mtime + 1.0,
        wal_mtime=0.0,
    )
    assert is_stale(entry_float_stale, dst) is True

    # Nanosecond comparison branch (mtime_ns > 0)
    entry_ns = DatabaseEntry(
        rel_path="a.db",
        abs_path=src,
        category=DatabaseCategory.AUXILIARY,
        is_encrypted=False,
        has_wal=False,
        wal_size=0,
        mtime=src_st.st_mtime,
        wal_mtime=0.0,
        mtime_ns=dst_st.st_mtime_ns + 1,
    )
    assert is_stale(entry_ns, dst) is True

    # Status file rejects symlinks and enforces 0600 without leaking identifiers
    victim = tmp_path / "secret_target.txt"
    victim.write_text("untouched", encoding="utf-8")
    sym_status = tmp_path / "sym.status"
    sym_status.symlink_to(victim)
    with pytest.raises(OSError, match="Symlink"):
        write_sync_status_file(sym_status, SyncSummary(total=2, synced=1, up_to_date=1), cli_exit=0)
    assert victim.read_text(encoding="utf-8") == "untouched"

    real_status = tmp_path / "sub" / "sync.status"
    write_sync_status_file(real_status, SyncSummary(total=2, synced=1, up_to_date=1), cli_exit=0)
    if sys.platform != "win32":
        assert (real_status.stat().st_mode & 0o777) == 0o600
    payload = real_status.read_text(encoding="utf-8")
    assert str(tmp_path) not in payload
    assert "wxid_" not in payload


def test_mcp_server_auto_sync_disabled_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    key = b"\x88" * 32
    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    session_id = "wxid_rt_off"
    tname = md5_table(session_id)
    msg_sql_v1 = (
        "CREATE TABLE Name2Id(row_id INT, user_name TEXT);"
        f"INSERT INTO Name2Id VALUES(1, '{session_id}');"
        "CREATE TABLE TimeStamp(timestamp INT); INSERT INTO TimeStamp VALUES(1730001000);"
        f'CREATE TABLE "{tname}"(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INT, local_type INT, '
        "sort_seq INT, real_sender_id INT, create_time INT, status INT, source TEXT, message_content TEXT, "
        "compress_content BLOB, WCDB_CT_message_content INT, WCDB_CT_source INT);"
        f'INSERT INTO "{tname}" VALUES(NULL, 1, 1, 1730001000, 1, 1730001000, 2, "", "v1", NULL, 0, 0);'
    )
    msg_sql_v2 = msg_sql_v1 + f'INSERT INTO "{tname}" VALUES(NULL, 2, 1, 1730002000, 1, 1730002000, 2, "", "v2", NULL, 0, 0);'

    generate_synthetic_encrypted_db(key, sql_script="CREATE TABLE contact(id INTEGER PRIMARY KEY, username TEXT UNIQUE, nick_name TEXT, remark TEXT, alias TEXT);", output_path=db_dir / "contact" / "contact.db")
    generate_synthetic_encrypted_db(key, sql_script=f"CREATE TABLE SessionTable(username TEXT PRIMARY KEY, unread_count INT, summary TEXT, last_timestamp INT); INSERT INTO SessionTable VALUES('{session_id}', 1, 'v1', 1730001000);", output_path=db_dir / "session" / "session.db")
    generate_synthetic_encrypted_db(key, sql_script=msg_sql_v1, output_path=db_dir / "message" / "message_0.db")

    keys_file = tmp_path / "keys.json"
    keys_file.write_text(
        json.dumps(
            {
                "contact/contact.db": {"enc_key": key.hex()},
                "session/session.db": {"enc_key": key.hex()},
                "message/message_0.db": {"enc_key": key.hex()},
            }
        ),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)

    cfg = WeChatConfig(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_rt_self",
    )
    SyncManager(cfg).sync_all()

    monkeypatch.setenv("WECHAT_MCP_AUTO_SYNC", "0")
    server = create_mcp_server(config=cfg, core_only=True)

    time.sleep(0.02)
    generate_synthetic_encrypted_db(key, sql_script=msg_sql_v2, output_path=db_dir / "message" / "message_0.db")

    # Auto-sync disabled: normal query still sees v1 until explicit refresh=True
    r_stale = server.call_tool_sync("wechat_core_messages", {"session": session_id, "latest": True})
    assert [m["content"] for m in r_stale["messages"]] == ["v1"]

    r_fresh = server.call_tool_sync("wechat_core_messages", {"session": session_id, "latest": True, "refresh": True})
    assert [m["content"] for m in r_fresh["messages"]] == ["v1", "v2"]
