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

"""Tests for Windows portability guards, SQLite URI safety, and P1 bug/privacy fixes."""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List

import pytest

from wechat_mcp import private_files
from wechat_mcp.config import Config
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import ShardManager, md5_table
from wechat_mcp.db.timeline import TimelineReader
from wechat_mcp.mcp.server import create_mcp_server
from wechat_mcp.watcher.triggers import TriggerRule, WatchTriggerEngine


def _create_msg_table(db: sqlite3.Connection, table_name: str) -> None:
    db.execute(
        f'CREATE TABLE "{table_name}" ('
        "local_id INTEGER PRIMARY KEY, "
        "server_id INTEGER, "
        "local_type INTEGER, "
        "sort_seq INTEGER, "
        "real_sender_id INTEGER, "
        "create_time INTEGER, "
        "status INTEGER, "
        "source TEXT, "
        "message_content TEXT, "
        "compress_content BLOB, "
        "WCDB_CT_message_content INTEGER"
        ");"
    )


def _sns_xml(
    *,
    post_id: str,
    username: str,
    nickname: str,
    media_id: str,
    media_md5: str,
    create_time: int = 1700000000,
) -> str:
    return (
        "<SnsDataItem><TimelineObject>"
        f"<id>{post_id}</id><username>{username}</username><createTime>{create_time}</createTime>"
        "<contentDesc>sample post</contentDesc>"
        '<location latitude="0" longitude="0"/>'
        "<ContentObject><type>7</type><mediaList><media>"
        f"<id>{media_id}</id><type>2</type>"
        f'<url type="1" md5="{media_md5}">http://example/full</url>'
        "</media></mediaList></ContentObject>"
        f"</TimelineObject><LocalExtraInfo><tid>{post_id}</tid><nickname>{nickname}</nickname></LocalExtraInfo></SnsDataItem>"
    )


def test_moments_cache_export_enforces_privacy_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """wechat_core_moments_cache_export blocks excluded authors and fails closed on unattributable cache items."""
    dec_dir = tmp_path / "decrypted"
    sns_dir = dec_dir / "sns"
    contact_dir = dec_dir / "contact"
    msg_dir = dec_dir / "message"
    sns_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)
    msg_dir.mkdir(parents=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute(
            "CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);"
        )
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice', 'Alice');")
        cdb.execute("INSERT INTO contact VALUES(2, 'wxid_secret', '', 'Secret', 'Secret');")
        cdb.commit()

    with sqlite3.connect(msg_dir / "message_0.db") as mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
        mdb.commit()

    alice_md5 = "11111111111111111111111111111111"
    secret_md5 = "22222222222222222222222222222222"
    with sqlite3.connect(sns_dir / "sns.db") as sdb:
        sdb.execute(
            "CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT)"
        )
        sdb.execute(
            "INSERT INTO SnsTimeLine VALUES(?, ?, ?, ?)",
            (
                101,
                "wxid_alice",
                _sns_xml(
                    post_id="101",
                    username="wxid_alice",
                    nickname="Alice",
                    media_id="media_alice",
                    media_md5=alice_md5,
                ),
                "",
            ),
        )
        sdb.execute(
            "INSERT INTO SnsTimeLine VALUES(?, ?, ?, ?)",
            (
                102,
                "wxid_secret",
                _sns_xml(
                    post_id="102",
                    username="wxid_secret",
                    nickname="Secret",
                    media_id="media_secret",
                    media_md5=secret_md5,
                ),
                "",
            ),
        )
        sdb.commit()

    # Build synthetic container cache with 5 files:
    # 1. allowed video by media_id
    # 2. excluded video by media_id
    # 3. excluded cover image named by md5(wxid_secret)
    # 4. allowed cover image named by md5(wxid_alice)
    # 5. opaque unattributable JPEG (must fail closed when exclusions are active)
    container = tmp_path / "container"
    video_dir = container / "cache" / "2026" / "Sns" / "Video"
    bkg_dir = container / "business" / "sns" / "bkg"
    video_dir.mkdir(parents=True)
    bkg_dir.mkdir(parents=True)

    (video_dir / "media_alice.mp4").write_bytes(b"mp4-alice")
    (video_dir / "media_secret.mp4").write_bytes(b"mp4-secret")
    secret_user_md5 = hashlib.md5(b"wxid_secret").hexdigest()
    alice_user_md5 = hashlib.md5(b"wxid_alice").hexdigest()
    (bkg_dir / f"{secret_user_md5}.jpg").write_bytes(b"\xff\xd8\xff\xe0secret-bkg")
    (bkg_dir / f"{alice_user_md5}.jpg").write_bytes(b"\xff\xd8\xff\xe0alice-bkg")
    (bkg_dir / "opaque_unknown_hash.jpg").write_bytes(b"\xff\xd8\xff\xe0unknown-bkg")

    monkeypatch.setattr(MomentsReader, "_container_root", lambda self: container)

    export_dir_restricted = tmp_path / "export_restricted"
    cfg_restricted = Config(
        db_dir=tmp_path / "raw_db",
        wechat_base_dir=container,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        media_export_dir=export_dir_restricted,
        wxid="wxid_self",
        excluded_contacts=["wxid_secret"],
    )
    reader = HistoryReader(dec_dir)
    server = create_mcp_server(config=cfg_restricted, reader=reader, core_only=True)
    res = server.call_tool_sync("wechat_core_moments_cache_export", {"limit": 10})

    exported_names = {Path(item["path"]).name for item in res["exported"]}
    assert res["privacy_filtered"] is True
    assert res["count"] == 2
    assert exported_names == {"media_alice.mp4", f"{alice_user_md5}.jpg"}
    assert res["excluded_count"] == 2
    assert res["skipped_unattributable"] == 1

    # Excluded and unattributable files must never be written to disk
    moments_out = export_dir_restricted / "moments"
    assert not (moments_out / "media_secret.mp4").exists()
    assert not (moments_out / f"{secret_user_md5}.jpg").exists()
    assert not (moments_out / "opaque_unknown_hash.jpg").exists()

    # Without exclusions, all 5 cache items export normally
    export_dir_open = tmp_path / "export_open"
    cfg_open = Config(
        db_dir=tmp_path / "raw_db",
        wechat_base_dir=container,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        media_export_dir=export_dir_open,
        wxid="wxid_self",
    )
    server_open = create_mcp_server(config=cfg_open, reader=reader, core_only=True)
    res_open = server_open.call_tool_sync("wechat_core_moments_cache_export", {"limit": 10})
    assert res_open["count"] == 5
    reader.shards.close()


def test_timeline_reads_overflow_shards_and_paginates(tmp_path: Path) -> None:
    """TimelineReader returns messages from attached + overflow shards, including overflow-only tables."""
    db_root = tmp_path / "db_storage"
    msg_dir = db_root / "message"
    contact_dir = db_root / "contact"
    session_dir = db_root / "session"
    msg_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)
    session_dir.mkdir(parents=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute(
            "CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);"
        )
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice', 'Alice');")
        cdb.execute("INSERT INTO contact VALUES(2, 'wxid_bob', '', 'Bob', 'Bob');")
        cdb.commit()

    # Only wxid_alice is listed in session.db; wxid_bob exists solely in overflow shard message_11.db
    with sqlite3.connect(session_dir / "session.db") as sdb:
        sdb.execute(
            "CREATE TABLE SessionTable(username TEXT PRIMARY KEY, type INT, unread_count INT, "
            "summary TEXT, last_timestamp INT, last_msg_sender TEXT);"
        )
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'latest', 1700011000, 'wxid_alice');")
        sdb.commit()

    t_alice = md5_table("wxid_alice")
    t_bob = md5_table("wxid_bob")

    for i in range(12):
        with sqlite3.connect(msg_dir / f"message_{i}.db") as db:
            db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(2, 'wxid_bob', 1);")
            _create_msg_table(db, t_alice)
            db.execute(
                f'INSERT INTO "{t_alice}" VALUES(1, ?, 1, 1, 1, ?, 2, "", ?, NULL, 0);',
                (1000 + i, 1700000000 + i * 1000, f"alice-shard-{i}"),
            )
            if i == 11:
                _create_msg_table(db, t_bob)
                db.execute(
                    f'INSERT INTO "{t_bob}" VALUES(1, 2011, 1, 1, 2, 1700099999, 2, "", "bob-overflow-only", NULL, 0);'
                )
            db.commit()

    reader = HistoryReader(db_root)
    tl = TimelineReader(reader)

    # Confirm shard 11 is actually an overflow shard beyond SQLite ATTACH limit
    reader.shards.get_connection()
    assert any(p.name == "message_11.db" for p in reader.shards._overflow_shards)

    # Paginate across all 13 messages (12 from alice across shards 0..11 + 1 from bob only in shard 11)
    collected: List[Dict[str, Any]] = []
    pages: List[Dict[str, Any]] = []
    cursor = None
    for _ in range(10):
        page = tl.query_timeline(limit=4, order="desc", cursor=cursor)
        pages.append(page)
        collected.extend(page["messages"])
        cursor = page["next_cursor"]
        if not page["has_more"]:
            break

    assert len(collected) == 13
    assert pages[0]["meta"]["shards_queried"] == 12
    assert pages[-1]["meta"]["truncated"] is False
    assert pages[0]["meta"]["coverage"]["sessions_scanned"] == 2
    assert pages[0]["meta"]["coverage"]["sessions_skipped"] == 0
    assert pages[0]["meta"]["coverage"]["sessions_errored"] == 0

    contents = [m["content"] for m in collected]
    assert contents[0] == "bob-overflow-only"
    assert collected[0]["session"] == "wxid_bob"
    assert collected[0]["shard"] == "shard_11"
    assert "alice-shard-11" in contents
    assert "alice-shard-0" in contents

    # Ascending order matches exact reverse
    asc = tl.query_timeline(limit=50, order="asc")
    assert [m["content"] for m in asc["messages"]] == list(reversed(contents))
    reader.shards.close()


def test_shard_manager_special_chars_in_path(tmp_path: Path) -> None:
    """ShardManager opens and attaches shards in directories containing spaces, quotes, #, and ?."""
    dir_name = (
        "dir with spaces 'quote' #hash %20"
        if sys.platform == "win32"
        else "dir with spaces 'quote' #hash ?query %20"
    )
    msg_dir = tmp_path / dir_name / "message"
    msg_dir.mkdir(parents=True)

    t_alice = md5_table("wxid_alice")
    for idx, text in ((0, "shard0-msg"), (1, "shard1-msg")):
        with sqlite3.connect(msg_dir / f"message_{idx}.db") as db:
            db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
            _create_msg_table(db, t_alice)
            db.execute(
                f'INSERT INTO "{t_alice}" VALUES(?, ?, 1, ?, 1, ?, 2, "", ?, NULL, 0);',
                (idx + 1, 100 + idx, idx + 1, 1700000000 + idx * 100, text),
            )
            db.commit()

    mgr = ShardManager(msg_dir)
    try:
        conn = mgr.get_connection()
        assert mgr.attached_schemas() == ["main", "shard_1"]
        assert mgr.table_exists(t_alice) is True
        rows = conn.execute(f'SELECT message_content, _shard FROM "v_{t_alice}" ORDER BY create_time ASC').fetchall()
        assert [(r[0], r[1]) for r in rows] == [("shard0-msg", "main"), ("shard1-msg", "shard_1")]
    finally:
        mgr.close()


def test_config_to_dict_redacts_summary_api_key(tmp_path: Path) -> None:
    """Config.to_dict() exposes summary_api_key_configured boolean and never emits the raw key."""
    secret = "sk-super-secret-summary-key"
    cfg = Config(
        db_dir=tmp_path / "db",
        wechat_base_dir=tmp_path,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=tmp_path / "decrypted",
        decoded_image_dir=tmp_path / "decoded",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_demo",
        summary_api_key=secret,
    )
    payload = cfg.to_dict()
    assert "summary_api_key" not in payload
    assert payload["summary_api_key_configured"] is True
    assert secret not in json.dumps(payload)


def test_private_files_windows_compat_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """private_files operates cleanly when POSIX-only pwd/geteuid/fchmod/O_NOFOLLOW/O_DIRECTORY are absent."""
    monkeypatch.setattr(private_files, "pwd", None)
    monkeypatch.setattr(private_files, "fcntl", None)
    monkeypatch.setattr(private_files.os, "geteuid", None, raising=False)
    monkeypatch.setattr(private_files.os, "fchmod", None, raising=False)
    monkeypatch.setattr(private_files.os, "fchown", None, raising=False)
    monkeypatch.setattr(private_files.os, "O_NOFOLLOW", 0, raising=False)
    monkeypatch.setattr(private_files.os, "O_DIRECTORY", 0, raising=False)
    monkeypatch.setattr(private_files.os, "O_NONBLOCK", 0, raising=False)

    assert private_files.invoking_user_owner() is None

    target = tmp_path / "nested_win" / "secret.txt"
    with private_files.cross_process_file_lock(target):
        with private_files.private_output(target, "w", replace=True) as out:
            out.write("hello-windows")

    with private_files.open_private_input(target, require_owner=True, mode="r") as inp:
        assert inp.read() == "hello-windows"

    # replace=False fallback when os.link is unavailable on Windows
    target_excl = tmp_path / "nested_win" / "exclusive.bin"
    monkeypatch.setattr(private_files.sys, "platform", "win32")

    def _no_link(_src: Any, _dst: Any) -> None:
        raise OSError(errno.ENOTSUP, "hard links unsupported")

    monkeypatch.setattr(private_files.os, "link", _no_link)
    with private_files.private_output(target_excl, "wb", replace=False) as out:
        out.write(b"\x00\x1a\x02binary-payload")
    assert target_excl.read_bytes() == b"\x00\x1a\x02binary-payload"

    # Existing target with replace=False must still raise FileExistsError without overwriting
    with pytest.raises(FileExistsError):
        with private_files.private_output(target_excl, "wb", replace=False) as out:
            out.write(b"overwrite-attempt")
    assert target_excl.read_bytes() == b"\x00\x1a\x02binary-payload"

    # prepare_private_database creates and opens cleanly under simulated Windows env
    db_path = tmp_path / "nested_win" / "private.sqlite"
    private_files.prepare_private_database(db_path)
    assert db_path.is_file()


def test_trigger_notify_returns_unsupported_on_non_darwin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WatchTriggerEngine notify action returns notify_unsupported on non-macOS when terminal-notifier is absent."""
    class _DummyReader:
        db_dir = tmp_path
        wxid = "wxid_self"

        def list_chats(self, **_kwargs: Any) -> List[Dict[str, Any]]:
            return []

    rule = TriggerRule(name="urgent", keywords=("urgent",), action="notify")
    engine = WatchTriggerEngine(_DummyReader(), [rule], state_path=tmp_path / "state.json")

    monkeypatch.setattr("wechat_mcp.watcher.triggers.shutil.which", lambda _name: None)
    monkeypatch.setattr("wechat_mcp.watcher.triggers.sys.platform", "win32")

    outcome = engine._dispatch_action(
        rule,
        {
            "rule": "urgent",
            "session_display_name": "Alice",
            "sender": "Alice",
            "preview": "urgent check",
        },
    )
    assert outcome == "notify_unsupported"
