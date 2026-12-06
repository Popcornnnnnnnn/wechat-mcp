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

"""Unit tests for offline DossierBuilder and deterministic open-loop cues."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import time

from wechat_mcp.db.dossier import DossierBuilder, format_dossier_markdown
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.watcher.recall import RecallArchive


def _build_dossier_fixture(tmp_path: Path) -> Path:
    db_dir = tmp_path / "decrypted"
    msg_dir = db_dir / "message"
    contact_dir = db_dir / "contact"
    session_dir = db_dir / "session"
    sns_dir = db_dir / "sns"
    fav_dir = db_dir / "favorite"
    for d in (msg_dir, contact_dir, session_dir, sns_dir, fav_dir):
        d.mkdir(parents=True, exist_ok=True)

    now = int(time.time())

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute("CREATE TABLE contact(id INT PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("CREATE TABLE chat_room(id INT PRIMARY KEY, username TEXT, owner TEXT);")
        cdb.execute("CREATE TABLE chatroom_member(room_id INT, member_id INT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', 'alice_a', 'Alice PM', 'Alice');")
        cdb.execute("INSERT INTO contact VALUES(2, 'wxid_alice2', 'alice_b', 'Alice Ops', 'Alice Two');")
        cdb.execute("INSERT INTO contact VALUES(3, 'wxid_self', '', 'Me', 'Self');")
        cdb.execute("INSERT INTO contact VALUES(4, 'group1@chatroom', '', '', 'Release Sync');")
        cdb.execute("INSERT INTO chat_room VALUES(10, 'group1@chatroom', 'wxid_self');")
        cdb.execute("INSERT INTO chatroom_member VALUES(10, 1);")
        cdb.execute("INSERT INTO chatroom_member VALUES(10, 3);")
        cdb.commit()

    with sqlite3.connect(session_dir / "session.db") as sdb:
        sdb.execute("CREATE TABLE SessionTable(username TEXT, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);")
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'See you tomorrow', ?, 'wxid_alice');", (now - 100,))
        sdb.execute("INSERT INTO SessionTable VALUES('group1@chatroom', 2, 0, 'Checked build', ?, 'wxid_alice');", (now - 50,))
        sdb.commit()

    t_alice = md5_table("wxid_alice")
    t_group = md5_table("group1@chatroom")
    with sqlite3.connect(msg_dir / "message_0.db") as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INT);")
        mdb.execute("INSERT INTO TimeStamp VALUES(?);", (now - 3600,))
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 0);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(2, 'wxid_self', 0);")
        for tbl in (t_alice, t_group):
            mdb.execute(
                f"""
                CREATE TABLE "{tbl}"(
                    local_id INT, server_id INT, local_type INT, sort_seq INT,
                    real_sender_id INT, create_time INT, status INT, source TEXT,
                    message_content TEXT, compress_content TEXT,
                    WCDB_CT_message_content INT, WCDB_CT_source INT
                );
                """
            )
        # Answered question, unanswered question from Alice, commitment, and shared file
        mdb.execute(f'INSERT INTO "{t_alice}" VALUES(1, 101, 1, 1, 1, ?, 3, "", "周三上线吗？", NULL, 0, 0);', (now - 3000,))
        mdb.execute(f'INSERT INTO "{t_alice}" VALUES(2, 102, 1, 2, 2, ?, 2, "", "对，明天发你测试报告。", NULL, 0, 0);', (now - 2500,))
        mdb.execute(f'INSERT INTO "{t_alice}" VALUES(3, 103, 49, 3, 1, ?, 3, "", "<msg><appmsg><title>spec_v2.pdf</title></appmsg></msg>", NULL, 0, 0);', (now - 1500,))
        mdb.execute(f'INSERT INTO "{t_alice}" VALUES(4, 104, 1, 4, 1, ?, 3, "", "预算审批过了吗？", NULL, 0, 0);', (now - 500,))
        mdb.execute(f'INSERT INTO "{t_group}" VALUES(1, 201, 1, 1, 1, ?, 3, "", "Released RC1 in group", NULL, 0, 0);', (now - 200,))
        mdb.commit()

    with sqlite3.connect(sns_dir / "sns.db") as sndb:
        sndb.execute(
            "CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT);"
        )
        feed_xml = (
            "<SnsDataItem><TimelineObject>"
            f"<id>9001</id><username>wxid_alice</username><createTime>{now - 400}</createTime>"
            "<contentDesc>Launching v0.2.0!</contentDesc>"
            "<ContentObject><mediaList><media><id>m1</id><type>2</type>"
            "<url>https://shmmsns.qpic.cn/sns/img?encfilekey=MOMENTS_SECRET</url>"
            "</media></mediaList></ContentObject>"
            "</TimelineObject></SnsDataItem>"
        )
        sndb.execute("INSERT INTO SnsTimeLine(tid, user_name, content, pack_info_buf) VALUES(9001, 'wxid_alice', ?, '');", (feed_xml,))
        sndb.commit()

    with sqlite3.connect(fav_dir / "favorite.db") as fdb:
        fdb.execute(
            "CREATE TABLE fav_db_item(local_id INTEGER PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(1, 3001, 5, ?, '<favitem><title>Roadmap</title><link>https://example.com/rm</link><fromusr>wxid_alice</fromusr></favitem>', 's1', 'wxid_alice', '', 0);",
            (now - 300,),
        )
        fdb.commit()

    return db_dir


def test_dossier_aggregates_all_signals_and_open_loops(tmp_path: Path):
    db_dir = _build_dossier_fixture(tmp_path)
    reader = HistoryReader(db_dir)
    moments = MomentsReader(db_dir)
    favorites = FavoritesReader(db_dir, reader=reader)
    recall = RecallArchive(db_dir, reader=reader)
    recall._persist_recall(
        {
            "server_id": 199,
            "session": "wxid_alice",
            "sender": "Alice PM",
            "content": "Oops wrong draft",
            "recalled_at": int(time.time()) - 100,
            "source": "tip",
        }
    )

    builder = DossierBuilder(
        reader,
        moments_reader=moments,
        recall_archive=recall,
        favorites_reader=favorites,
        self_wxid="wxid_self",
    )

    # Ambiguity resolution lists multiple Alices while ranking best match first
    resolved = builder.resolve_contact("Alice")
    assert resolved["found"] is True
    assert len(resolved["candidates"]) == 2

    dossier = builder.build("wxid_alice", days=30, max_messages=50)
    assert dossier["found"] is True
    assert dossier["contact"]["display_name"] == "Alice PM"
    assert dossier["relationship"]["dm_count"] == 4
    assert dossier["relationship"]["shared_group_count"] == 1
    assert dossier["shared_groups"][0]["username"] == "group1@chatroom"
    assert dossier["shared_groups"][0]["recent_contact_messages"] == 1
    assert len(dossier["shared_media"]) == 1
    assert dossier["shared_media"][0]["title"] == "spec_v2.pdf"
    assert len(dossier["moments"]) == 1
    assert "MOMENTS_SECRET" not in str(dossier["moments"])
    assert len(dossier["recalls"]) == 1
    assert len(dossier["favorites"]) == 1

    # Open loops: "周三上线吗？" was answered, "预算审批过了吗？" was NOT
    unanswered = dossier["open_loops"]["unanswered_questions"]
    assert len(unanswered) == 1
    assert "预算审批过了吗" in unanswered[0]["text"]
    assert unanswered[0]["direction"] == "incoming"

    commitments = dossier["open_loops"]["commitments"]
    assert len(commitments) == 1
    assert commitments[0]["who"] == "self"
    assert "明天发你测试报告" in commitments[0]["text"]

    md = format_dossier_markdown(dossier)
    assert "# Person Dossier: Alice PM" in md
    assert "预算审批过了吗" in md
    assert "group1@chatroom" in md


def test_dossier_unknown_contact_degrades_gracefully(tmp_path: Path):
    db_dir = tmp_path / "empty_dec"
    db_dir.mkdir(parents=True)
    builder = DossierBuilder(HistoryReader(db_dir))
    res = builder.build("nonexistent_person")
    assert res["found"] is False
    assert res["direct_messages"] == []
    assert "No matching contact found" in format_dossier_markdown(res)


def test_moments_import_order_and_readonly_api_cold_start(tmp_path: Path):
    """MomentsReader imports cleanly alone and REST cold-start writes no recall/index DBs."""
    import subprocess
    import sys

    from tests.conftest import TEST_API_TOKEN
    from wechat_mcp.api.server import create_api_app
    from wechat_mcp.db.multimodal_index import INDEX_FILENAME

    proc = subprocess.run(
        [sys.executable, "-c", "from wechat_mcp.db.moments import MomentsReader"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    empty_dir = tmp_path / "cold_api"
    empty_dir.mkdir()
    reader = HistoryReader(empty_dir)
    create_api_app(reader=reader, api_token=TEST_API_TOKEN)
    assert not (empty_dir / "recall-archive.sqlite").exists()
    assert not (empty_dir / INDEX_FILENAME).exists()
    reader.shards.close()
