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

"""Tests for PR 2 cross-platform foundation, import isolation, and sync/trigger/shard hardening."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List

import pytest

from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from wechat_mcp.crypto import sync as sync_mod
from wechat_mcp.crypto.decrypt import PAGE_SZ, SALT_SZ, derive_mac_key, encrypt_database, encrypt_page
from wechat_mcp.crypto.kdf import (
    _read_page1_safe,
    _resolve_contained_db,
    derive_db_key_from_passphrase,
)
from wechat_mcp.crypto.sync import (
    DatabaseCategory,
    DatabaseEntry,
    SyncStatus,
    sync_database_file,
)
from wechat_mcp.daemon import (
    LaunchdServiceManager,
    UnsupportedServiceManager,
    get_service_manager,
)
from wechat_mcp.db.shards import ShardManager, md5_table
from wechat_mcp.platform.fs import clone_or_copy, private_dir, private_tempdir, reject_symlinks, safe_replace
from wechat_mcp.platform.notifier import FallbackNotifier, MacOSNotifier, get_notifier, send_notification
from wechat_mcp.platform.paths import AppDirs, get_app_dirs, get_wechat_search_roots
from wechat_mcp.watcher.kqueue import VnodeWatch
from wechat_mcp.watcher.triggers import TriggerRule, WatchTriggerEngine


def test_sync_imports_without_loading_lldb_keys_or_mcp_errors() -> None:
    """Importing wechat_mcp.crypto.sync in a fresh interpreter never loads lldb_keys or mcp.errors."""
    repo_src = str((Path(__file__).resolve().parents[1] / "src").resolve())
    env = dict(os.environ)
    env["PYTHONPATH"] = repo_src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    probe = (
        "import json, sys, wechat_mcp.crypto.sync; "
        "loaded = sorted(m for m in sys.modules if m.startswith('wechat_mcp.')); "
        "print(json.dumps(loaded))"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    loaded_modules = set(json.loads(res.stdout))
    assert "wechat_mcp.crypto.sync" in loaded_modules
    assert "wechat_mcp.crypto.kdf" in loaded_modules
    assert "wechat_mcp.platform.secrets" in loaded_modules
    assert "wechat_mcp.crypto.lldb_keys" not in loaded_modules
    assert "wechat_mcp.crypto.passphrase_keys" not in loaded_modules
    assert "wechat_mcp.mcp.errors" not in loaded_modules


def test_vnode_watch_wait_sleeps_without_kqueue_and_exposes_is_event_driven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When kqueue is absent, wait() sleeps for timeout instead of spinning, and close() wakes it."""
    monkeypatch.setattr("wechat_mcp.watcher.kqueue.HAS_KQUEUE", False)
    watcher = VnodeWatch(tmp_path)
    try:
        assert watcher._queue is None
        assert watcher.is_event_driven is False

        t0 = time.monotonic()
        changed = watcher.wait(timeout=0.06)
        elapsed = time.monotonic() - t0
        assert changed is False
        assert elapsed >= 0.045, f"Expected bounded sleep without busy-spin, elapsed={elapsed:.4f}s"

        # close() interrupts an active wait() promptly instead of hanging for full timeout
        done = threading.Event()
        wait_elapsed: List[float] = []

        def _waiter() -> None:
            start = time.monotonic()
            watcher.wait(timeout=5.0)
            wait_elapsed.append(time.monotonic() - start)
            done.set()

        th = threading.Thread(target=_waiter, daemon=True)
        th.start()
        time.sleep(0.03)
        watcher.close()
        assert done.wait(timeout=1.0), "watcher.close() did not interrupt non-kqueue wait()"
        assert wait_elapsed[0] < 1.0
        assert watcher.is_event_driven is False
    finally:
        watcher.close()

    # When kqueue is present on BSD/macOS, is_event_driven reflects live _queue state
    watcher_real = VnodeWatch(tmp_path)
    try:
        assert watcher_real.is_event_driven is (watcher_real._queue is not None)
    finally:
        watcher_real.close()
    assert watcher_real.is_event_driven is False


def test_sync_stable_src_detects_wal_mutation_and_retries_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A mid-copy WAL mutation triggers a clean snapshot retry before checkpoint/HMAC verification."""
    key = b"\x33" * 32
    src_db = tmp_path / "src" / "message" / "message_0.db"
    dst_db = tmp_path / "dec" / "message" / "message_0.db"
    generate_synthetic_encrypted_db(
        key,
        sql_script="CREATE TABLE msg(id INT, body TEXT); INSERT INTO msg VALUES(1, 'stable-after-retry');",
        output_path=src_db,
    )
    src_wal = Path(str(src_db) + "-wal")
    src_wal.write_bytes(b"")

    st = src_db.stat()
    wal_st = src_wal.stat()
    entry = DatabaseEntry(
        rel_path="message/message_0.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_MESSAGE,
        is_encrypted=True,
        has_wal=True,
        wal_size=wal_st.st_size,
        mtime=st.st_mtime,
        wal_mtime=wal_st.st_mtime,
        mtime_ns=st.st_mtime_ns,
        wal_mtime_ns=wal_st.st_mtime_ns,
    )

    real_copy = sync_mod._copy_regular_snapshot
    wal_copy_calls = 0
    checkpoint_calls = 0
    real_checkpoint = sync_mod.checkpoint_wal

    def mutating_copy(src: Path, dst: Path) -> bool:
        nonlocal wal_copy_calls
        ok = real_copy(src, dst)
        if src == src_wal:
            wal_copy_calls += 1
            if wal_copy_calls == 1:
                # Mutate WAL mid-copy on attempt 1 (without changing main DB) using a valid empty 32-byte WAL header
                # so Tier 3 pure-Python WAL replay on CI runners without libsqlcipher succeeds on attempt 2.
                hdr_prefix = struct.pack(">IIIIII", 0x377F0682, 3007000, PAGE_SZ, 0, 0x11223344, 0x55667788)
                s0, s1 = sync_mod._wal_checksum_bytes(hdr_prefix, little_endian_words=True)
                valid_empty_wal = hdr_prefix + struct.pack(">II", s0, s1)
                src_wal.write_bytes(valid_empty_wal)
                st_cur = src_wal.stat()
                os.utime(src_wal, ns=(st_cur.st_atime_ns, st_cur.st_mtime_ns + 5_000_000))
        return ok

    def tracked_checkpoint(snap_db: Path, snap_wal: Path, key_bytes: bytes, sqlcipher_bin: Any = None) -> bool:
        nonlocal checkpoint_calls
        checkpoint_calls += 1
        return real_checkpoint(snap_db, snap_wal, key_bytes, sqlcipher_bin)

    monkeypatch.setattr(sync_mod, "_copy_regular_snapshot", mutating_copy)
    monkeypatch.setattr(sync_mod, "checkpoint_wal", tracked_checkpoint)
    monkeypatch.setattr(sync_mod.time, "sleep", lambda _s: None)

    result = sync_database_file(entry, dst_db, key, force=True, max_retries=2)
    assert result.status == SyncStatus.SYNCED
    # Attempt 1 saw WAL mutation and retried BEFORE checkpoint_wal; attempt 2 ran cleanly
    assert wal_copy_calls == 2
    assert checkpoint_calls == 1
    assert (Path(str(dst_db) + ".syncstate.json")).is_file()

    with contextlib.closing(sqlite3.connect(dst_db)) as conn:
        rows = conn.execute("SELECT body FROM msg").fetchall()
    assert rows == [("stable-after-retry",)]


def test_incremental_wal_sync_aborts_when_wal_mutates_mid_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_try_incremental_wal_sync returns False when -wal changes during snapshot copy."""
    key = b"\x52" * 32
    salt = b"\x19" * SALT_SZ
    plain_db = tmp_path / "plain.db"
    with contextlib.closing(sqlite3.connect(plain_db)) as conn:
        conn.execute("PRAGMA page_size = 4096;")
        conn.executescript("CREATE TABLE t(id INT); INSERT INTO t VALUES(1);")
        conn.commit()
    src_db = tmp_path / "src" / "session" / "session.db"
    dst_db = tmp_path / "dec" / "session" / "session.db"
    src_db.parent.mkdir(parents=True)
    dst_db.parent.mkdir(parents=True)
    encrypt_database(plain_db, src_db, key, salt=salt)
    dst_db.write_bytes(plain_db.read_bytes())
    dst_db.chmod(0o600)

    src_st = src_db.stat()
    sync_mod._write_syncstate(dst_db, src_st, salt, page_size=PAGE_SZ, reserve=80)

    src_wal = Path(str(src_db) + "-wal")
    src_wal.write_bytes(b"\x37\x7f\x06\x82" + b"\x00" * 60)
    st_wal = src_wal.stat()
    os.utime(src_wal, ns=(st_wal.st_atime_ns, dst_db.stat().st_mtime_ns + 5_000_000))
    st_wal = src_wal.stat()

    entry = DatabaseEntry(
        rel_path="session/session.db",
        abs_path=src_db,
        category=DatabaseCategory.CORE_SESSION,
        is_encrypted=True,
        has_wal=True,
        wal_size=st_wal.st_size,
        mtime=src_st.st_mtime,
        wal_mtime=st_wal.st_mtime,
        mtime_ns=src_st.st_mtime_ns,
        wal_mtime_ns=st_wal.st_mtime_ns,
    )

    real_copy = sync_mod._copy_regular_snapshot

    def mutate_wal_during_inc_copy(src: Path, dst: Path) -> bool:
        ok = real_copy(src, dst)
        if src == src_wal:
            src_wal.write_bytes(b"\x37\x7f\x06\x82" + b"\xff" * 120)
            st2 = src_wal.stat()
            os.utime(src_wal, ns=(st2.st_atime_ns, st2.st_mtime_ns + 5_000_000))
        return ok

    monkeypatch.setattr(sync_mod, "_copy_regular_snapshot", mutate_wal_during_inc_copy)
    tmp_stage = tmp_path / "stage"
    tmp_stage.mkdir()
    assert sync_mod._try_incremental_wal_sync(entry, dst_db, key, tmp_stage) is False


def test_trigger_engine_serializes_concurrent_threads_without_double_fire(
    tmp_path: Path,
) -> None:
    """Concurrent evaluate_once calls across sibling engines never lose seen_keys or double-fire."""
    now = int(time.time())
    arch_file = tmp_path / "alerts.jsonl"
    state_file = tmp_path / "trigger-state.json"

    class _SlowReader:
        def __init__(self) -> None:
            self.db_dir = tmp_path
            self.wxid = "wxid_self"
            self.messages: List[Dict[str, Any]] = [
                {
                    "server_id": 100,
                    "create_time": now - 60,
                    "sender": "Alice",
                    "sender_wxid": "wxid_alice",
                    "content": "initial baseline",
                }
            ]

        def list_chats(self, limit: int = 30) -> List[Dict[str, Any]]:
            return [
                {
                    "username": "wxid_alice",
                    "display_name": "Alice",
                    "is_group": False,
                    "last_timestamp": now,
                }
            ]

        def list_contacts(self, query: str = "", limit: int = 50) -> List[Dict[str, Any]]:
            return []

        def get_messages(self, session: str, **kwargs: Any) -> Dict[str, Any]:
            # Small sleep widens the race window if locking were missing
            time.sleep(0.015)
            return {"messages": list(self.messages)}

    reader = _SlowReader()
    rule = TriggerRule(
        name="urgent_archive",
        keywords=("urgent",),
        action="archive_file",
        archive_path=str(arch_file),
        cooldown_seconds=0,
    )

    # Seed baseline state first
    seeder = WatchTriggerEngine(reader, [rule], state_path=state_file, self_wxid="wxid_self")
    assert seeder.evaluate_once()["seeded"] is True

    # Add one matching message and race 6 concurrent engine instances against the same state file
    reader.messages.append(
        {
            "server_id": 101,
            "create_time": now + 10,
            "sender": "Alice",
            "sender_wxid": "wxid_alice",
            "content": "Urgent production alert",
        }
    )

    barrier = threading.Barrier(6)

    def _worker(_idx: int) -> Dict[str, Any]:
        eng = WatchTriggerEngine(reader, [rule], state_path=state_file, self_wxid="wxid_self")
        barrier.wait(timeout=5.0)
        return eng.evaluate_once()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, range(6)))

    total_fired = sum(r["fired"] for r in results)
    assert total_fired == 1, f"Expected exactly 1 trigger fire across concurrent runners, got {total_fired}"

    lines = [json.loads(ln) for ln in arch_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1
    assert lines[0]["rule"] == "urgent_archive"
    assert lines[0]["server_id"] == 101

    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert f"urgent_archive|wxid_alice|101|{now + 10}" in persisted["seen_keys"]
    assert persisted["cursors"]["wxid_alice"] == [now + 10, 101]


def test_platform_paths_notifier_fs_kdf_and_service_manager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AppDirs, Windows discovery roots, Notifier fallback, PrivateFS, KDF, and ServiceManager work cleanly."""
    fake_home = tmp_path / "win_user"
    docs_root = fake_home / "Documents" / "xwechat_files"
    appdata_root = tmp_path / "Roaming"
    appdata_wx = appdata_root / "Tencent" / "xwechat" / "xwechat_files"
    reg_wx = tmp_path / "CustomWeChatData" / "xwechat_files"
    docs_root.mkdir(parents=True)
    appdata_wx.mkdir(parents=True)
    reg_wx.mkdir(parents=True)

    # AppDirs per platform
    dirs_mac = get_app_dirs(home=fake_home, platform="darwin")
    assert dirs_mac.config_dir == fake_home / ".config" / "wechat-mcp"
    assert dirs_mac.data_dir == fake_home / ".local" / "share" / "wechat-mcp"
    assert dirs_mac.runtime_dir == fake_home / ".local" / "share" / "wechat-mcp" / "runtime"
    assert dirs_mac.cache_dir == fake_home / "Library" / "Caches" / "wechat-mcp"

    dirs_linux = AppDirs.resolve(home=fake_home, platform="linux")
    assert dirs_linux.cache_dir == fake_home / ".cache" / "wechat-mcp"

    dirs_win = AppDirs.resolve(home=fake_home, platform="win32")
    assert dirs_win.config_dir == fake_home / ".config" / "wechat-mcp"
    assert dirs_win.cache_dir == fake_home / "AppData" / "Local" / "wechat-mcp" / "cache"

    # Windows WeChat 4.x search roots (registry override + Documents + APPDATA)
    monkeypatch.setenv("APPDATA", str(appdata_root))
    monkeypatch.setattr(
        "wechat_mcp.platform.paths._probe_windows_wechat_registry_save_path",
        lambda _home: reg_wx,
    )
    win_roots = get_wechat_search_roots(home=fake_home, platform="win32", existing_only=True)
    assert win_roots == [reg_wx, docs_root, appdata_wx]

    # Notifier protocol + non-darwin fallback
    monkeypatch.setattr("wechat_mcp.platform.notifier.shutil.which", lambda _name: None)
    assert isinstance(get_notifier(platform="darwin"), MacOSNotifier)
    assert isinstance(get_notifier(platform="win32"), FallbackNotifier)
    assert isinstance(get_notifier(platform="linux"), FallbackNotifier)
    assert send_notification(title="Test", message="Body", platform="win32") == "notify_unsupported"
    assert send_notification(title="Test", message="Body", platform="linux") == "notify_unsupported"

    # ServiceManager selection
    assert isinstance(get_service_manager(platform="darwin"), LaunchdServiceManager)
    non_darwin_svc = get_service_manager(platform="win32")
    assert isinstance(non_darwin_svc, UnsupportedServiceManager)
    assert non_darwin_svc.supported is False
    with pytest.raises(RuntimeError, match="macOS"):
        non_darwin_svc.install(
            plist_dir=tmp_path / "plists",
            status_file=tmp_path / "sync.status",
            load=True,
        )

    # PrivateFS helpers (private_dir, private_tempdir, reject_symlinks, clone_or_copy)
    pdir = private_dir(tmp_path / "priv_dir")
    assert pdir.is_dir()
    tdir = private_tempdir(prefix="wxtest_", dir=pdir)
    assert tdir.is_dir() and tdir.parent == pdir
    src_file = tdir / "src.bin"
    dst_file = tdir / "dst.bin"
    src_file.write_bytes(b"hello-clone-or-copy")
    clone_or_copy(src_file, dst_file)
    assert dst_file.read_bytes() == b"hello-clone-or-copy"
    assert reject_symlinks(dst_file) == dst_file

    # Pure KDF + safe page1/containment helpers
    pp = bytes(range(1, 33))
    salt = b"S" * SALT_SZ
    k1 = derive_db_key_from_passphrase(pp, salt)
    k2 = derive_db_key_from_passphrase(pp.hex(), salt)
    assert k1 == k2 and len(k1) == 32
    db_root = tmp_path / "kdf_db"
    db_file = db_root / "sub" / "sample.db"
    db_file.parent.mkdir(parents=True)
    enc_p1 = encrypt_page(k1, derive_mac_key(k1, salt), b"SQLite format 3\x00" + b"\x00" * (PAGE_SZ - 16), 1, salt=salt)
    db_file.write_bytes(enc_p1)
    assert _resolve_contained_db(db_root, "sub/sample.db") == db_file
    assert _resolve_contained_db(db_root, "../escape.db") is None
    assert _read_page1_safe(db_file) == enc_p1


def test_safe_replace_coordinates_with_shard_manager_on_windows_sharing_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """safe_replace releases open ShardManager handles on WinError 32 and queries reopen seamlessly."""
    msg_dir = tmp_path / "message"
    msg_dir.mkdir(parents=True)
    tname = md5_table("wxid_win_test")
    shard0 = msg_dir / "message_0.db"

    def _write_shard(path: Path, body: str) -> None:
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_win_test', 0);")
            db.execute(f'CREATE TABLE "{tname}"(local_id INT, message_content TEXT);')
            db.execute(f'INSERT INTO "{tname}" VALUES(1, ?);', (body,))
            db.commit()

    _write_shard(shard0, "v1-initial")

    mgr = ShardManager(msg_dir)
    try:
        conn1 = mgr.get_connection()
        rows1 = [r[0] for r in conn1.execute(f'SELECT message_content FROM "{tname}"').fetchall()]
        assert rows1 == ["v1-initial"]
        assert mgr._connection is not None

        staged = tmp_path / "staged_message_0.db"
        _write_shard(staged, "v2-replaced")

        real_replace = os.replace
        calls = {"n": 0}

        def simulated_windows_replace(src: Any, dst: Any) -> None:
            calls["n"] += 1
            # Simulate Windows ERROR_SHARING_VIOLATION while ShardManager holds open handle
            if mgr._connection is not None:
                err = PermissionError(13, "The process cannot access the file because it is being used")
                err.winerror = 32  # type: ignore[attr-defined]
                raise err
            real_replace(src, dst)

        monkeypatch.setattr("wechat_mcp.platform.fs.os.replace", simulated_windows_replace)
        safe_replace(staged, shard0, max_attempts=4, base_delay=0.001)

        assert calls["n"] == 2
        assert mgr._connection is None  # Released cleanly to allow replace

        # Subsequent query transparently reopens the newly replaced shard
        conn2 = mgr.get_connection()
        rows2 = [r[0] for r in conn2.execute(f'SELECT message_content FROM "{tname}"').fetchall()]
        assert rows2 == ["v2-replaced"]
    finally:
        mgr.close()
