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

"""Tests for agent-first message formatting, HistoryReader upgrades, and actionable errors."""
from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from wechat_mcp.db.message_format import (
    extract_match_snippet,
    format_message_for_agent,
    strip_group_sender_prefix,
)
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.mcp.errors import ERROR_SCHEMA, safe_error


def _create_msg_table(db: sqlite3.Connection, tname: str) -> None:
    db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS "{tname}"(
            local_id INT, server_id INT, local_type INT, sort_seq INT,
            real_sender_id INT, create_time INT, status INT, source TEXT,
            message_content TEXT, compress_content TEXT,
            WCDB_CT_message_content INT, WCDB_CT_source INT
        );
        """
    )


def _setup_multi_shard_db(root: Path) -> HistoryReader:
    db_dir = root / "decrypted"
    msg_dir = db_dir / "message"
    contact_dir = db_dir / "contact"
    session_dir = db_dir / "session"
    msg_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)
    session_dir.mkdir(parents=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.executemany(
            "INSERT INTO contact VALUES (?, ?, ?, ?, ?);",
            [
                (1, "wxid_alice01", "alice_alias", "Alice PM", "Alice Nick"),
                (2, "wxid_bob0002", "bob_alias", "Bob Eng", "Bob"),
                (3, "wxid_alice02", "", "Alice Design", "Alice D"),
                (4, "room1@chatroom", "", "", "Core Eng Group"),
                (5, "room_old@chatroom", "", "", "Archive Group"),
            ],
        )
        cdb.commit()

    with sqlite3.connect(session_dir / "session.db") as sdb:
        sdb.execute(
            "CREATE TABLE SessionTable(username TEXT, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);"
        )
        sdb.executemany(
            "INSERT INTO SessionTable VALUES (?, ?, ?, ?, ?, ?);",
            [
                ("room1@chatroom", 2, 5, "Latest deploy ok", 2000, "wxid_alice01"),
                ("wxid_alice01", 1, 0, "See you at 3pm", 1800, "wxid_alice01"),
                ("wxid_bob0002", 1, 2, "Review PR", 1500, "wxid_bob0002"),
                ("room_old@chatroom", 2, 0, "Old archive", 500, "wxid_bob0002"),
            ],
        )
        sdb.commit()

    room_t = md5_table("room1@chatroom")
    alice_t = md5_table("wxid_alice01")
    old_room_t = md5_table("room_old@chatroom")

    # Shard 0 holds messages 1..4 in room1 + alice + old_room
    with sqlite3.connect(msg_dir / "message_0.db") as m0:
        m0.execute("CREATE TABLE TimeStamp(timestamp INT);")
        m0.execute("INSERT INTO TimeStamp VALUES(1000);")
        m0.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        m0.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES (1, 'wxid_alice01', 0), (2, 'wxid_bob0002', 0);")
        _create_msg_table(m0, room_t)
        _create_msg_table(m0, alice_t)
        _create_msg_table(m0, old_room_t)

        quote_xml = (
            "wxid_bob0002:\n"
            "<msg><appmsg><title>Sounds good!</title><type>57</type>"
            "<refermsg><type>3</type><svrid>102</svrid><fromusr>wxid_alice01</fromusr>"
            "<displayname>Alice PM</displayname>"
            "<content>&lt;msg&gt;&lt;img md5='deadbeef' aeskey='secret' width='800' height='600'/&gt;&lt;/msg&gt;</content>"
            "</refermsg></appmsg></msg>"
        )
        sticker_xml = (
            "wxid_alice01:\n"
            '<msg><emoji fromusername="wxid_alice01" md5="abc123" aeskey="SUPERSECRET" '
            'cdnurl="https://cdn.example.com/e?authkey=XYZ" width="240" height="240" /></msg>'
        )
        m0.executemany(
            f'INSERT INTO "{room_t}" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, 0);',
            [
                (1, 101, 1, 10, 1, 1000, 2, "", "wxid_alice01:\nKickoff meeting tomorrow"),
                (2, 102, 3, 20, 1, 1010, 2, "", 'wxid_alice01:\n<msg><img md5="abc" aeskey="SECRETKEY1" width="1280" height="720" cdnmidimgurl="https://mmbiz.qpic.cn/foo"/></msg>'),
                (3, 103, 49, 30, 2, 1020, 2, "", quote_xml),
                (4, 104, 47, 40, 1, 1030, 2, "", sticker_xml),
            ],
        )
        m0.execute(
            f'INSERT INTO "{alice_t}" VALUES (1, 201, 1, 10, 1, 1800, 2, "", "Deploy checklist keyword inside DM", NULL, 0, 0);'
        )
        m0.execute(
            f'INSERT INTO "{old_room_t}" VALUES (1, 301, 1, 10, 2, 500, 2, "", "Deploy checklist keyword in archive", NULL, 0, 0);'
        )
        m0.commit()

    # Create filler shards 1..10 so shard 11 is an overflow shard (>10)
    for idx in range(1, 11):
        with sqlite3.connect(msg_dir / f"message_{idx}.db") as ms:
            ms.execute("CREATE TABLE TimeStamp(timestamp INT);")
            ms.execute("INSERT INTO TimeStamp VALUES(1200);")
            ms.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
            ms.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES (1, 'wxid_alice01', 0), (2, 'wxid_bob0002', 0);")
            ms.commit()

    with sqlite3.connect(msg_dir / "message_11.db") as m11:
        m11.execute("CREATE TABLE TimeStamp(timestamp INT);")
        m11.execute("INSERT INTO TimeStamp VALUES(2000);")
        m11.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        m11.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES (1, 'wxid_alice01', 0), (2, 'wxid_bob0002', 0);")
        _create_msg_table(m11, room_t)
        file_xml = (
            "<msg><appmsg><title>architecture-spec.pdf</title><type>6</type>"
            "<appattach><totallen>2097152</totallen></appattach></appmsg></msg>"
        )
        m11.executemany(
            f'INSERT INTO "{room_t}" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, 0);',
            [
                (5, 105, 49, 50, 2, 1900, 2, "", file_xml),
                (6, 106, 1, 60, 1, 2000, 2, "", "Latest deploy ok for release"),
            ],
        )
        m11.commit()

    return HistoryReader(db_dir)


def test_format_message_variants_and_security():
    # Normal colons in prose are untouched; XML group prefix is stripped even without sender_wxid
    assert strip_group_sender_prefix("Agenda: review at 3pm") == "Agenda: review at 3pm"
    assert strip_group_sender_prefix("wxid_u1:\nhello", sender_wxid="wxid_u1") == "hello"
    assert strip_group_sender_prefix("wxid_u1:\n<msg><emoji /></msg>").startswith("<msg>")

    # Image + sticker never leak aeskey or cdnurl
    img_fmt = format_message_for_agent(
        '<msg><img aeskey="LEAK_ME" cdnmidimgurl="https://mmbiz.qpic.cn/p?authkey=SECRET" width="640" height="480" /></msg>',
        3,
    )
    assert img_fmt["text"] == "[图片 640x480]"
    assert "LEAK_ME" not in img_fmt["text"]
    assert "SECRET" not in img_fmt["text"]

    sticker_fmt = format_message_for_agent(
        '<msg><emoji aeskey="LEAK_EMOJI" cdnurl="https://v.qq.com/x?token=TOK" /></msg>',
        47,
    )
    assert sticker_fmt == {"text": "[表情]", "kind": "sticker", "is_compact_summary": True}

    # Voice, video, location, contact card, sysmsg
    assert format_message_for_agent('<msg><voicemsg voicelength="6400"/></msg>', 34)["text"] == "[语音 6s]"
    assert format_message_for_agent('<msg><videomsg playlength="18"/></msg>', 43)["text"] == "[视频 18s]"

    loc_fmt = format_message_for_agent(
        '<msg><location x="31.23" y="121.47" label="Shanghai" poiname="Bund" /></msg>',
        48,
    )
    assert loc_fmt["text"] == "[位置] Bund (Shanghai)"
    assert loc_fmt["location"]["name"] == "Bund"

    card_fmt = format_message_for_agent(
        '<msg username="wxid_private_999" nickname="Carol" />',
        42,
    )
    assert card_fmt["text"] == "[名片] Carol"
    assert "wxid_private_999" not in card_fmt["text"]

    sys_fmt = format_message_for_agent(
        'Bob invited <_wc_custom_link_ color="#576B95">Carol</_wc_custom_link_> to join',
        10000,
    )
    assert sys_fmt["text"] == "Bob invited Carol to join"

    # Link strips auth query params; mini program; merged forward; transfer; XXE rejected
    link_fmt = format_message_for_agent(
        "<msg><appmsg><title>Release Notes</title><des>Summary</des><type>5</type>"
        "<url>https://example.com/post?id=42&amp;token=SECRET_TOK</url></appmsg></msg>",
        49,
    )
    assert "Release Notes" in link_fmt["text"]
    assert "SECRET_TOK" not in link_fmt["text"]
    assert link_fmt["url"] == "https://example.com/post?id=42"

    mp_fmt = format_message_for_agent(
        "<msg><appmsg><title>Order Status</title><type>33</type>"
        "<weappinfo><sourcedisplayname>ShopApp</sourcedisplayname></weappinfo></appmsg></msg>",
        49,
    )
    assert mp_fmt["text"] == "[小程序:ShopApp] Order Status"

    fwd_fmt = format_message_for_agent(
        "<msg><appmsg><title>Group Chat History</title><des>Alice: hi</des><type>19</type></appmsg></msg>",
        49,
    )
    assert fwd_fmt["text"].startswith("[聊天记录] Group Chat History")

    pay_fmt = format_message_for_agent(
        "<msg><appmsg><type>2000</type><wcpayinfo><pay_memo>Lunch</pay_memo></wcpayinfo></appmsg></msg>",
        49,
    )
    assert pay_fmt["text"] == "[转账/红包] Lunch"

    xxe_fmt = format_message_for_agent(
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><msg><appmsg><title>&xxe;</title><type>5</type></appmsg></msg>',
        49,
    )
    assert "etc/passwd" not in xxe_fmt["text"]

    snip = extract_match_snippet("A" * 40 + " important TARGET phrase here " + "B" * 40, "target", radius=15)
    assert "TARGET" in snip
    assert snip.startswith("…") and snip.endswith("…")


def test_list_chats_filters_and_resolve_session(tmp_path: Path):
    reader = _setup_multi_shard_db(tmp_path)

    all_chats = reader.list_chats()
    assert len(all_chats) == 4
    assert all("last_time" in c and c["last_time"] for c in all_chats)

    groups = reader.list_chats(is_group=True)
    assert [c["username"] for c in groups] == ["room1@chatroom", "room_old@chatroom"]

    unread = reader.list_chats(unread_only=True)
    assert [c["username"] for c in unread] == ["room1@chatroom", "wxid_bob0002"]

    recent_groups = reader.list_chats(is_group=True, since_time=1000, query="Core")
    assert [c["username"] for c in recent_groups] == ["room1@chatroom"]

    # Fuzzy + exact + ambiguous session resolution
    by_nick = reader.resolve_session("Bob")
    assert by_nick["found"] is True
    assert by_nick["ambiguous"] is False
    assert by_nick["session"] == "wxid_bob0002"

    by_id = reader.resolve_session("wxid_alice01")
    assert by_id["found"] is True
    assert by_id["ambiguous"] is False
    assert by_id["session"] == "wxid_alice01"

    ambig = reader.resolve_session("Alice")
    assert ambig["found"] is True
    assert ambig["ambiguous"] is True
    assert ambig["session"] is None
    assert len(ambig["candidates"]) == 2

    missing = reader.resolve_session("nonexistent_person")
    assert missing["found"] is False
    assert missing["session"] is None


def test_get_messages_latest_sender_until_and_compact_overflow(tmp_path: Path):
    reader = _setup_multi_shard_db(tmp_path)

    # Latest 3 messages across shard_0 + overflow shard_11, returned chronologically ASC
    latest_res = reader.get_messages("room1@chatroom", limit=3, latest=True, compact=True)
    assert latest_res["total"] == 6
    assert [m["server_id"] for m in latest_res["messages"]] == [104, 105, 106]
    assert latest_res["messages"][0]["content"] == "[表情]"
    assert latest_res["messages"][1]["content"] == "[文件] architecture-spec.pdf (2.0 MB)"
    assert latest_res["messages"][1]["file_size"] == 2097152
    assert latest_res["messages"][2]["content"] == "Latest deploy ok for release"

    # Quoted reply compact check + zero secret leakage
    q_page = reader.get_messages("room1@chatroom", limit=1, offset=2, compact=True)
    q_msg = q_page["messages"][0]
    assert q_msg["server_id"] == 103
    assert q_msg["content_kind"] == "quote_reply"
    assert q_msg["quoted"]["sender"] == "Alice PM"
    assert q_msg["quoted"]["content"] == "[图片 800x600]"
    assert q_msg["quoted"]["server_id"] == 102
    assert "SECRET" not in q_msg["content"]

    # Sender filter + until_time + descending order across overflow shards
    bob_msgs = reader.get_messages("room1@chatroom", sender="Bob Eng", until_time=1950, order="desc", compact=True)
    assert bob_msgs["total"] == 2
    assert [m["server_id"] for m in bob_msgs["messages"]] == [105, 103]

    with pytest.raises(ValueError):
        reader.get_messages("room1@chatroom", order="invalid")


def test_get_context_and_search_messages_upgrades(tmp_path: Path):
    reader = _setup_multi_shard_db(tmp_path)

    # Context window spanning boundary between shard_0 (104) and overflow shard_11 (105)
    ctx = reader.get_context("room1@chatroom", server_id=104, before=2, after=2, compact=True)
    assert ctx["found"] is True
    assert ctx["chat_name"] == "Core Eng Group"
    assert ctx["is_group"] is True
    assert ctx["before_count"] == 2
    assert ctx["after_count"] == 2
    assert [m["server_id"] for m in ctx["messages"]] == [102, 103, 104, 105, 106]
    assert ctx["messages"][2]["is_anchor"] is True
    assert "is_anchor" not in ctx["messages"][0]

    # Context by around_time
    ctx_ts = reader.get_context("room1@chatroom", around_time=1905, before=1, after=1, compact=True)
    assert ctx_ts["found"] is True
    assert ctx_ts["anchor_server_id"] == 105
    assert [m["server_id"] for m in ctx_ts["messages"]] == [104, 105, 106]

    # Search with recency order (Alice DM ts=1800 beats old room ts=500) + enrichment
    hits = reader.search_messages("keyword", limit=10, compact=True)
    assert len(hits) == 2
    assert hits[0]["session"] == "wxid_alice01"
    assert hits[0]["chat_name"] == "Alice PM"
    assert hits[0]["is_group"] is False
    assert "snippet" in hits[0]
    assert hits[1]["session"] == "room_old@chatroom"

    # Search offset, time filter, and type pushdown
    paged_hits = reader.search_messages("keyword", offset=1, limit=1, compact=True)
    assert len(paged_hits) == 1
    assert paged_hits[0]["session"] == "room_old@chatroom"

    # Phantom XML attribute queries do NOT return compact media noise hits
    assert reader.search_messages("SUPERSECRET", session="room1@chatroom", compact=True) == []

    # File title search works across overflow shard with compact snippet
    spec_hits = reader.search_messages("architecture-spec", sender="Bob", type_=49, compact=True)
    assert len(spec_hits) == 1
    assert spec_hits[0]["session"] == "room1@chatroom"
    assert spec_hits[0]["chat_name"] == "Core Eng Group"
    assert spec_hits[0]["is_group"] is True
    assert "[文件]" in spec_hits[0]["content"]


def test_safe_error_actionable_hints_preserve_contract():
    base_err = safe_error(ValueError("bad /Users/test_user/file"))
    assert base_err["schema"] == ERROR_SCHEMA
    assert "/Users/[USER]" in base_err["message"]
    assert "hint" not in base_err

    locked_err = safe_error(sqlite3.OperationalError("database is locked"), retryable=True)
    assert locked_err["schema"] == ERROR_SCHEMA
    assert locked_err["retryable"] is True
    assert "locked" in locked_err["hint"].lower()

    missing_err = safe_error(FileNotFoundError("/Users/mock/decrypted/contact.db"))
    assert "doctor" in missing_err["hint"] or "sync" in missing_err["hint"]

    custom_err = safe_error("fail", hint="check /Users/mock/cfg", retryable=False)
    assert custom_err["hint"] == "check /Users/[USER]/cfg"
    assert custom_err["retryable"] is False

    short_wxid_err = safe_error("lookup failed for wxid_alice01")
    assert "wxid_alice01" not in short_wxid_err["message"]
    assert "[REDACTED_WXID]" in short_wxid_err["message"]


def test_p2_redaction_and_edge_cases(tmp_path: Path):
    # 1. Type 50 voip call, empty sysmsg with aeskey, and unknown XML type never leak raw XML/secrets
    assert format_message_for_agent('<voip><aeskey>SECRET</aeskey></voip>', 50)["text"] == "[语音/视频通话]"
    assert format_message_for_agent('<sysmsg aeskey="SECRET"></sysmsg>', 10000)["text"] == "[系统消息]"
    assert format_message_for_agent('<msg><custom aeskey="SECRET"/></msg>', 99)["text"] == "[类型99消息]"
    assert format_message_for_agent('<msg aeskey="SECRET" unclosed', 99)["text"] == "[类型99消息]"

    # 2. Quote reply without displayname never leaks fromusr wxid
    q_fmt = format_message_for_agent(
        "<msg><appmsg><title>Noted</title><type>57</type>"
        "<refermsg><type>1</type><svrid>11</svrid><fromusr>wxid_secret_sender</fromusr>"
        "<content>original text</content></refermsg></appmsg></msg>",
        49,
    )
    assert "wxid_secret_sender" not in q_fmt["text"]
    assert q_fmt["quoted"]["sender"] == ""

    # 3. strip_group_sender_prefix strips wxid_...:\n even without sender_wxid
    assert strip_group_sender_prefix("wxid_fallback01:\nplain group message") == "plain group message"

    # 4. mp.weixin.qq.com preserves canonical article query params and strips auth params
    wx_art = format_message_for_agent(
        "<msg><appmsg><title>Deep Dive</title><type>5</type>"
        "<url>https://mp.weixin.qq.com/s?__biz=MzA=&amp;mid=123&amp;idx=1&amp;sn=abc&amp;chksm=SECRET&amp;pass_ticket=TOK</url>"
        "</appmsg></msg>",
        49,
    )
    assert wx_art["url"] == "https://mp.weixin.qq.com/s?__biz=MzA%3D&mid=123&idx=1&sn=abc"
    assert "SECRET" not in wx_art["url"]
    assert "TOK" not in wx_art["url"]

    # 5. list_chats without session.db sorts across ALL tables before slicing offset/limit
    no_sess_dir = tmp_path / "no_session_db"
    msg_dir = no_sess_dir / "message"
    msg_dir.mkdir(parents=True)
    t_old = "Msg_" + "0" * 32
    t_new = "Msg_" + "f" * 32
    with sqlite3.connect(msg_dir / "message_0.db") as db:
        db.execute("CREATE TABLE TimeStamp(timestamp INT);")
        db.execute("INSERT INTO TimeStamp VALUES(300);")
        _create_msg_table(db, t_old)
        _create_msg_table(db, t_new)
        db.execute(f'INSERT INTO "{t_old}" VALUES (1, 1, 1, 1, 1, 100, 2, "", "old", NULL, 0, 0);')
        db.execute(f'INSERT INTO "{t_new}" VALUES (1, 2, 1, 1, 1, 300, 2, "", "new", NULL, 0, 0);')
        db.commit()
    no_sess_reader = HistoryReader(no_sess_dir)
    top1 = no_sess_reader.list_chats(limit=1)
    assert len(top1) == 1
    assert top1[0]["username"] == t_new
    assert top1[0]["last_timestamp"] == 300

    # 6. Malformed SessionTable.last_timestamp does not abort _ensure_table_map
    mal_dir = tmp_path / "malformed_ts"
    (mal_dir / "message").mkdir(parents=True)
    (mal_dir / "session").mkdir(parents=True)
    with sqlite3.connect(mal_dir / "session" / "session.db") as sdb:
        sdb.execute(
            "CREATE TABLE SessionTable(username TEXT, type INT, unread_count INT, summary TEXT, last_timestamp TEXT, last_msg_sender TEXT);"
        )
        sdb.execute("INSERT INTO SessionTable VALUES ('wxid_badts1', 1, 0, '', 'not_an_int', '');")
        sdb.execute("INSERT INTO SessionTable VALUES ('wxid_goodts2', 1, 0, '', 500, '');")
        sdb.commit()
    mal_reader = HistoryReader(mal_dir)
    assert mal_reader.resolve_table_info(md5_table("wxid_goodts2"))["last_timestamp"] == 500

    # 7. _safe_http_url drops userinfo@ authority while keeping canonical mp.weixin params
    spoof_mp = format_message_for_agent(
        "<msg><appmsg><title>Article</title><type>5</type>"
        "<url>https://evil.com@mp.weixin.qq.com/s?__biz=MzA=&amp;sn=abc&amp;chksm=SECRET</url>"
        "</appmsg></msg>",
        49,
    )
    assert spoof_mp["url"] == "https://mp.weixin.qq.com/s?__biz=MzA%3D&sn=abc"
    assert "evil.com" not in spoof_mp["url"]

    spoof_gen = format_message_for_agent(
        "<msg><appmsg><title>Site</title><type>5</type>"
        "<url>https://user:pass@example.com/a?token=SECRET</url></appmsg></msg>",
        49,
    )
    assert spoof_gen["url"] == "https://example.com/a"
    assert "user:pass" not in spoof_gen["url"]

    # 8. get_messages(sender=...) SQL pushdown pagination & nonexistent sender
    multi_reader = _setup_multi_shard_db(tmp_path / "pushdown")
    bob_p1 = multi_reader.get_messages("room1@chatroom", sender="Bob Eng", limit=1, offset=0, latest=True, compact=True)
    bob_p2 = multi_reader.get_messages("room1@chatroom", sender="Bob Eng", limit=1, offset=1, latest=True, compact=True)
    assert bob_p1["total"] == 2
    assert bob_p1["messages"][0]["server_id"] == 105
    assert bob_p2["messages"][0]["server_id"] == 103
    nobody = multi_reader.get_messages("room1@chatroom", sender="NoSuchPerson")
    assert nobody["total"] == 0 and nobody["messages"] == []


