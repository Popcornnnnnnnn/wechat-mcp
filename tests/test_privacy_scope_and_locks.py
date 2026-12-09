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

"""Tests for canonical privacy_scope parity (MCP/REST), pagination, fail-closed checks, and concurrency locks."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import patch

from click.testing import CliRunner
import pytest

from tests.conftest import TEST_API_TOKEN, authenticated_api_client
from wechat_mcp.api.server import create_api_app
from wechat_mcp.cli import main as cli_main
from wechat_mcp.config import Config
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.sender import SenderResolver
from wechat_mcp.db.shards import md5_table
from wechat_mcp.mcp.server import create_mcp_server
from wechat_mcp.privacy import PrivacyPolicy
from wechat_mcp.privacy_scope import (
    PolicyProvider,
    PrivacyMetadataError,
    SessionMetaIndex,
    filter_favorite,
    is_target_excluded,
)
from wechat_mcp.watcher.recall import RecallArchive


def _create_msg_table(db: sqlite3.Connection, tname: str) -> None:
    db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS "{tname}"(
            local_id INTEGER PRIMARY KEY,
            server_id INTEGER,
            local_type INTEGER,
            sort_seq INTEGER,
            real_sender_id INTEGER,
            create_time INTEGER,
            status INTEGER,
            source TEXT,
            message_content TEXT,
            compress_content BLOB,
            WCDB_CT_message_content INTEGER DEFAULT 0,
            WCDB_CT_source INTEGER DEFAULT 0
        );
        """
    )


def _make_base_storage(tmp_path: Path) -> tuple[Path, Config]:
    db_dir = tmp_path / "decrypted"
    for sub in ("contact", "session", "message", "favorite"):
        (db_dir / sub).mkdir(parents=True, exist_ok=True)

    with contextlib.closing(sqlite3.connect(db_dir / "contact" / "contact.db")) as db:
        db.execute(
            """
            CREATE TABLE contact(
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                alias TEXT,
                remark TEXT,
                nick_name TEXT,
                tags TEXT
            );
            """
        )
        db.executemany(
            "INSERT INTO contact VALUES(?, ?, ?, ?, ?, ?);",
            [
                (1, "wxid_alice", "alice_a", "Alice Boss", "Alice", "work"),
                (2, "wxid_bob", "bob_a", "Bob Dev", "Bob", "eng"),
                (3, "wxid_test_hidden", "hidden_a", "Secret Person", "Hidden", "private"),
                (4, "team_work@chatroom", "", "", "Team Room", "work"),
                (5, "secret_ops@chatroom", "", "", "Secret Ops", "classified"),
            ],
        )
        db.commit()

    with contextlib.closing(sqlite3.connect(db_dir / "session" / "session.db")) as db:
        db.execute(
            """
            CREATE TABLE SessionTable(
                username TEXT PRIMARY KEY,
                type INTEGER,
                unread_count INTEGER,
                summary TEXT,
                last_timestamp INTEGER,
                last_msg_sender TEXT
            );
            """
        )
        db.executemany(
            "INSERT INTO SessionTable VALUES(?, ?, ?, ?, ?, ?);",
            [
                ("wxid_alice", 1, 1, "hello alice", 1710000200, "wxid_alice"),
                ("team_work@chatroom", 2, 0, "team chat", 1710000150, "wxid_bob"),
                ("secret_ops@chatroom", 2, 0, "classified", 1710000100, "wxid_alice"),
                ("wxid_test_hidden", 1, 0, "hidden note", 1710000050, "wxid_test_hidden"),
            ],
        )
        db.commit()

    cfg = Config(
        wechat_base_dir=tmp_path,
        db_dir=db_dir,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=db_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        wxid="wxid_me",
        runtime_dir=tmp_path / "runtime",
        excluded_contacts=["wxid_test_hidden"],
        excluded_groups=["secret_ops@chatroom"],
        excluded_tags=["classified"],
    )
    return db_dir, cfg


def test_rest_and_mcp_dossier_privacy_parity(tmp_path: Path) -> None:
    """REST /api/dossier/{contact} filters candidates, groups, favorites, moments, and recalls identically to MCP."""
    db_dir, cfg = _make_base_storage(tmp_path)
    reader = HistoryReader(db_dir)

    unfiltered_dossier: Dict[str, Any] = {
        "schema": "wechat.core.v1",
        "found": True,
        "query": "Alice",
        "contact": {"username": "wxid_alice", "display_name": "Alice Boss"},
        "candidates": [
            {"username": "wxid_alice", "display_name": "Alice Boss"},
            {"username": "wxid_test_hidden", "display_name": "Secret Person"},
            {"username": "secret_ops@chatroom", "display_name": "Secret Ops"},
        ],
        "relationship": {"dm_count": 2, "shared_group_count": 2},
        "direct_messages": [
            {"create_time": 100, "sender": "Alice Boss", "sender_wxid": "wxid_alice", "content": "Visible DM"},
            {"create_time": 101, "sender": "Secret Person", "sender_wxid": "wxid_test_hidden", "content": "Leaked DM"},
        ],
        "shared_groups": [
            {"username": "team_work@chatroom", "display_name": "Team Room"},
            {"username": "secret_ops@chatroom", "display_name": "Secret Ops"},
        ],
        "favorites": [
            {"local_id": 1, "from_user": "wxid_alice", "title": "Visible Fav"},
            {"local_id": 2, "from_user": "wxid_test_hidden", "title": "Hidden Author Fav"},
            {
                "local_id": 3,
                "from_user": "wxid_alice",
                "title": "Merged Forward With Hidden Nested Item",
                "items": [{"from_user": "wxid_test_hidden", "title": "secret attachment"}],
            },
        ],
        "moments": [
            {"tid": 1, "user_name": "wxid_alice", "nickname": "Alice", "text": "Visible Moment"},
            {"tid": 2, "user_name": "wxid_test_hidden", "nickname": "Hidden", "text": "Hidden Moment"},
        ],
        "recalls": [
            {"server_id": 10, "session": "team_work@chatroom", "sender_wxid": "wxid_alice", "content": "Visible recall"},
            {"server_id": 11, "session": "secret_ops@chatroom", "sender_wxid": "wxid_alice", "content": "Hidden room recall"},
            {"server_id": 12, "session": "team_work@chatroom", "sender_wxid": "wxid_test_hidden", "content": "Hidden sender recall"},
        ],
    }

    app = create_api_app(config=cfg, reader=reader, api_token=TEST_API_TOKEN)
    client = authenticated_api_client(app)
    mcp_server = create_mcp_server(config=cfg, reader=reader)

    with patch("wechat_mcp.db.dossier.DossierBuilder.build", return_value=unfiltered_dossier):
        rest_resp = client.get("/api/dossier/wxid_alice?days=0")
        assert rest_resp.status_code == 200
        rest_data = rest_resp.json()
        mcp_data = mcp_server.call_tool_sync(
            "wechat_core_dossier", {"contact": "wxid_alice", "days": 0, "format": "json"}
        )

    for payload in (rest_data, mcp_data):
        assert [c["username"] for c in payload["candidates"]] == ["wxid_alice"]
        assert [g["username"] for g in payload["shared_groups"]] == ["team_work@chatroom"]
        assert payload["relationship"]["shared_group_count"] == 1
        assert [m["content"] for m in payload["direct_messages"]] == ["Visible DM"]
        assert [f["local_id"] for f in payload["favorites"]] == [1]
        assert [p["tid"] for p in payload["moments"]] == [1]
        assert [r["server_id"] for r in payload["recalls"]] == [10]

    # Excluded target itself returns excluded=True on both REST and MCP
    rest_excl = client.get("/api/dossier/Secret%20Person")
    assert rest_excl.status_code == 200
    assert rest_excl.json()["excluded"] is True
    assert rest_excl.json()["found"] is False

    mcp_excl = mcp_server.call_tool_sync("wechat_core_dossier", {"contact": "Secret Person"})
    assert mcp_excl["excluded"] is True
    assert mcp_excl["found"] is False

    reader.shards.close()


def test_rest_favorites_nested_author_and_quoted_scrubbing(tmp_path: Path) -> None:
    """filter_favorite and /api/favorites drop nested excluded items and scrub excluded quoted replies."""
    db_dir, cfg = _make_base_storage(tmp_path)
    policy = PrivacyPolicy.from_env_and_config(cfg, env={})
    reader = HistoryReader(db_dir)
    meta = SessionMetaIndex.build(reader, include_chats=True, policy=policy)

    # Nested forwarded item from excluded person is dropped
    nested_excluded = {
        "local_id": 10,
        "from_user": "wxid_alice",
        "title": "Forwarded Thread",
        "items": [{"sender_wxid": "wxid_test_hidden", "title": "secret"}],
    }
    assert filter_favorite(policy, nested_excluded, meta) is None

    # Visible favorite quoting an excluded author has quoted metadata & prefix scrubbed across text fields
    quoted_fav = {
        "local_id": 11,
        "from_user": "wxid_alice",
        "title": "Note",
        "text": "[回复 Secret Person: private text]\npublic takeaway",
        "quoted": {"sender_wxid": "wxid_test_hidden", "sender": "Secret Person", "text": "private text"},
    }
    cleaned = filter_favorite(policy, quoted_fav, meta)
    assert cleaned is not None
    assert "quoted" not in cleaned
    assert "private text" not in cleaned["text"]
    assert "public takeaway" in cleaned["text"]
    assert cleaned["text"].startswith("[回复 已隐藏]")

    reader.shards.close()


def test_rest_privacy_pagination_beyond_old_caps_and_over_2000_contacts(tmp_path: Path) -> None:
    """Pagination works past old caps (chats>1000, favs>500, recalls>1000, index>200) and >2000 contacts."""
    db_dir = tmp_path / "decrypted"
    for sub in ("contact", "session", "message", "favorite"):
        (db_dir / sub).mkdir(parents=True, exist_ok=True)

    # 1. Insert 2,500 contacts (contact #2450 is excluded by remark & tag beyond the old 2000 cap!)
    with contextlib.closing(sqlite3.connect(db_dir / "contact" / "contact.db")) as db:
        db.execute(
            "CREATE TABLE contact(id INTEGER PRIMARY KEY, username TEXT UNIQUE, alias TEXT, remark TEXT, nick_name TEXT, tags TEXT);"
        )
        rows = []
        for i in range(1, 2501):
            uname = f"wxid_user_{i:04d}"
            remark = "Ultra Hidden Tail" if i == 2450 else f"User {i:04d}"
            tags = "secret_tail_tag" if i == 2450 else "normal"
            rows.append((i, uname, f"a_{i}", remark, f"Nick {i}", tags))
        db.executemany("INSERT INTO contact VALUES(?, ?, ?, ?, ?, ?);", rows)
        db.commit()

    # 2. Insert 1,250 chats (every 10th excluded by tag/contact, plus #2450 at the top)
    with contextlib.closing(sqlite3.connect(db_dir / "session" / "session.db")) as db:
        db.execute(
            "CREATE TABLE SessionTable(username TEXT PRIMARY KEY, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);"
        )
        sess_rows = [("wxid_user_2450", 1, 0, "tail secret", 1800000000, "wxid_user_2450")]
        for i in range(1, 1251):
            uname = f"wxid_user_{i:04d}"
            sess_rows.append((uname, 1, 0, f"summary {i}", 1790000000 - i, uname))
        db.executemany("INSERT INTO SessionTable VALUES(?, ?, ?, ?, ?, ?);", sess_rows)
        db.commit()

    # 3. Insert 620 favorites (50 from excluded wxid_user_2450, 570 visible -> past old 500 cap!)
    with contextlib.closing(sqlite3.connect(db_dir / "favorite" / "favorite.db")) as db:
        db.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        fav_rows = []
        for i in range(1, 621):
            is_hidden = i <= 50
            from_u = "wxid_user_2450" if is_hidden else "wxid_user_0001"
            xml = f"<favitem><title>Fav Item {i:04d}</title><desc>body {i}</desc><fromusr>{from_u}</fromusr></favitem>"
            fav_rows.append((i, 10000 + i, 5, 1750000000 + i, xml, f"s{i}", from_u, "", 0))
        db.executemany("INSERT INTO fav_db_item VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?);", fav_rows)
        db.commit()

    # 4. Insert 1,150 recalls (50 from excluded wxid_user_2450, 1,100 visible -> past old 1000 cap!)
    recall_path = db_dir / "recall-archive.sqlite"
    with contextlib.closing(sqlite3.connect(recall_path)) as db:
        db.execute(
            """
            CREATE TABLE recalls(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER UNIQUE,
                session TEXT NOT NULL,
                sender TEXT,
                content TEXT,
                recalled_at INTEGER NOT NULL,
                source TEXT NOT NULL,
                media_path TEXT,
                sender_wxid TEXT,
                chatroom_id TEXT,
                seq INTEGER,
                created_at INTEGER,
                detected_at INTEGER
            );
            """
        )
        db.execute("CREATE TABLE processed_tips(tip_server_id INTEGER PRIMARY KEY);")
        rec_rows = []
        for i in range(1, 1151):
            is_hidden = i <= 50
            sess = "wxid_user_2450" if is_hidden else "wxid_user_0001"
            rec_rows.append(
                (20000 + i, sess, sess, f"recalled msg {i:04d}", 1760000000 + i, "tip", None, sess, None, i, 1760000000 + i, 1760000000 + i)
            )
        db.executemany(
            "INSERT INTO recalls(server_id, session, sender, content, recalled_at, source, media_path, sender_wxid, chatroom_id, seq, created_at, detected_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            rec_rows,
        )
        db.commit()

    # 5. Populate multimodal index with 260 matching entries (30 excluded, 230 visible -> past old 200 cap!)
    idx = MultimodalIndex(db_dir)
    idx._ensure_schema()
    with contextlib.closing(idx._connect_rw()) as conn:
        for i in range(1, 261):
            is_hidden = i <= 30
            sess = "wxid_user_2450" if is_hidden else "wxid_user_0001"
            idx._upsert_entry(
                conn,
                doc_key=f"chat:test:{i:04d}",
                source_kind="chat",
                session=sess,
                source_id=str(i),
                title=f"Doc {i:04d}",
                text=f"quarterly benchmark report item {i:04d}",
                created_at=1770000000 + i,
                backend="chat_history",
                metadata={"sender_wxid": sess},
            )
        conn.commit()

    cfg = Config(
        wechat_base_dir=tmp_path,
        db_dir=db_dir,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=db_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        wxid="wxid_me",
        runtime_dir=tmp_path / "runtime",
        excluded_tags=["secret_tail_tag"],
    )
    reader = HistoryReader(db_dir)

    # Verify >2000 contact metadata is complete and excludes contact #2450 by remark/wxid/tag
    policy = PrivacyPolicy.from_env_and_config(cfg, env={})
    meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
    assert "wxid_user_2450" in meta_index.meta_map
    assert is_target_excluded(policy, "Ultra Hidden Tail", meta_index) is True
    assert is_target_excluded(policy, md5_table("wxid_user_2450"), meta_index) is True

    app = create_api_app(config=cfg, reader=reader, api_token=TEST_API_TOKEN)
    client = authenticated_api_client(app)

    # /api/chats past old 1000 cap
    r_chats = client.get("/api/chats?limit=50&offset=1100")
    assert r_chats.status_code == 200
    chats = r_chats.json()
    assert len(chats) == 50
    assert all(c["username"] != "wxid_user_2450" for c in chats)

    # /api/favorites past old 500 cap & exact non-truncated total
    r_fav_first = client.get("/api/favorites?limit=20&offset=0")
    assert r_fav_first.status_code == 200
    assert r_fav_first.json()["total"] == 570
    assert r_fav_first.json()["has_more"] is True

    r_fav_tail = client.get("/api/favorites?limit=20&offset=550")
    assert r_fav_tail.status_code == 200
    fav_tail = r_fav_tail.json()
    assert len(fav_tail["favorites"]) == 20
    assert fav_tail["total"] == 570
    assert fav_tail["has_more"] is False
    assert all(f["from_user"] != "wxid_user_2450" for f in fav_tail["favorites"])

    # /api/recalls past old 1000 cap & exact non-truncated total
    r_rec_tail = client.get("/api/recalls?limit=20&offset=1050")
    assert r_rec_tail.status_code == 200
    rec_tail = r_rec_tail.json()
    assert len(rec_tail["recalls"]) == 20
    assert rec_tail["total"] == 1100
    assert rec_tail["has_more"] is True
    assert all(r["session"] != "wxid_user_2450" for r in rec_tail["recalls"])

    # /api/index/search past old 200 cap & exact non-truncated total
    r_idx_tail = client.get("/api/index/search?q=benchmark&limit=20&offset=215")
    assert r_idx_tail.status_code == 200
    idx_tail = r_idx_tail.json()
    assert len(idx_tail["results"]) == 15
    assert idx_tail["total"] == 230
    assert idx_tail["has_more"] is False
    assert all(hit["session"] != "wxid_user_2450" for hit in idx_tail["results"])

    reader.shards.close()


def test_session_meta_index_fails_closed_on_metadata_error(tmp_path: Path) -> None:
    """When privacy metadata fails to load under an active policy, both REST and MCP fail closed."""
    db_dir, cfg = _make_base_storage(tmp_path)
    reader = HistoryReader(db_dir)

    app = create_api_app(config=cfg, reader=reader, api_token=TEST_API_TOKEN)
    client = authenticated_api_client(app)
    mcp_server = create_mcp_server(config=cfg, reader=reader)

    with patch.object(reader, "list_chats", side_effect=RuntimeError("simulated disk error")):
        with pytest.raises(PrivacyMetadataError):
            SessionMetaIndex.build(
                reader, include_chats=True, policy=PrivacyPolicy.from_env_and_config(cfg, env={})
            )

        rest_res = client.get("/api/chats")
        assert rest_res.status_code == 503
        assert "wxid_test_hidden" not in rest_res.text

        mcp_res = mcp_server.call_tool_sync("wechat_core_sessions")
        assert mcp_res["schema"] == "wechat.core.error.v1"
        assert mcp_res["error_type"] == "PrivacyMetadataError"

    reader.shards.close()


def test_mcp_health_filters_privacy_excluded_blocked_targets(tmp_path: Path) -> None:
    """wechat_core_health never leaks raw privacy-excluded targets via blocked_targets."""
    db_dir, cfg = _make_base_storage(tmp_path)
    cfg.send_blocked_targets = ["wxid_bob", "wxid_test_hidden", "Secret Person"]
    reader = HistoryReader(db_dir)

    server = create_mcp_server(config=cfg, reader=reader)
    health = server.call_tool_sync("wechat_core_health")
    assert health["status"] == "ok"
    assert health["blocked_targets"] == ["wxid_bob"]
    assert health["blocked_targets_count"] == 3
    serialized = json.dumps(health, ensure_ascii=False)
    assert "wxid_test_hidden" not in serialized
    assert "Secret Person" not in serialized

    # Without privacy exclusions, blocked_targets remains backwards-compatible
    cfg_open = Config(
        wechat_base_dir=tmp_path,
        db_dir=db_dir,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=db_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        wxid="wxid_me",
        runtime_dir=tmp_path / "runtime",
        send_blocked_targets=["wxid_bob", "wxid_alice"],
    )
    server_open = create_mcp_server(config=cfg_open, reader=reader)
    health_open = server_open.call_tool_sync("wechat_core_health")
    assert health_open["blocked_targets"] == ["wxid_bob", "wxid_alice"]
    assert health_open["blocked_targets_count"] == 2

    reader.shards.close()


def test_policy_provider_thread_safety_under_concurrent_updates() -> None:
    """PolicyProvider returns consistent policies under concurrent env and config mutations."""
    env_dict: Dict[str, str] = {"WECHAT_EXCLUDED_CONTACTS": "wxid_alice"}
    cfg = SimpleNamespace(
        excluded_contacts=["wxid_bob"],
        excluded_groups=[],
        excluded_tags=[],
    )
    provider = PolicyProvider(cfg, env=env_dict)
    barrier = threading.Barrier(5)
    stop = threading.Event()
    errors: List[BaseException] = []
    observed: List[PrivacyPolicy] = []

    def _writer() -> None:
        try:
            barrier.wait(timeout=5.0)
            for i in range(1000):
                if i % 2 == 0:
                    env_dict["WECHAT_EXCLUDED_CONTACTS"] = f"wxid_user_{i:04d}"
                    env_dict["WECHAT_EXCLUDED_TAGS"] = "vip"
                else:
                    env_dict.pop("WECHAT_EXCLUDED_CONTACTS", None)
                    env_dict.pop("WECHAT_EXCLUDED_TAGS", None)
                    cfg.excluded_contacts = [f"wxid_user_{i:04d}"]
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    def _reader() -> None:
        try:
            barrier.wait(timeout=5.0)
            while not stop.is_set():
                pol = provider.get()
                assert isinstance(pol, PrivacyPolicy)
                assert isinstance(pol.excluded_contacts, tuple)
                assert isinstance(pol.excluded_tags, tuple)
                observed.append(pol)
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(_writer)] + [pool.submit(_reader) for _ in range(4)]
        for f in futs:
            f.result()

    assert not errors
    assert len(observed) > 0

    # Converges cleanly to final state
    env_dict["WECHAT_EXCLUDED_CONTACTS"] = "wxid_alice"
    env_dict["WECHAT_EXCLUDED_TAGS"] = "private"
    final_pol = provider.get()
    assert final_pol.is_excluded("wxid_alice") is True
    assert final_pol.is_excluded("wxid_other", tags=["private"]) is True


def test_multimodal_index_concurrent_index_chats_and_search_monotonic_cursors(tmp_path: Path) -> None:
    """Concurrent index_chats + search yields zero database-locked errors and monotonic index_cursors."""
    db_root = tmp_path / "decrypted"
    msg_dir = db_root / "message"
    contact_dir = db_root / "contact"
    session_dir = db_root / "session"
    for d in (msg_dir, contact_dir, session_dir):
        d.mkdir(parents=True, exist_ok=True)

    with contextlib.closing(sqlite3.connect(contact_dir / "contact.db")) as db:
        db.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        db.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Boss', 'Alice');")
        db.commit()

    with contextlib.closing(sqlite3.connect(session_dir / "session.db")) as db:
        db.execute("CREATE TABLE SessionTable(username TEXT, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);")
        db.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'latest', 1710000100, 'wxid_alice');")
        db.commit()

    tname = md5_table("wxid_alice")
    with contextlib.closing(sqlite3.connect(msg_dir / "message_0.db")) as db:
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
        db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
        _create_msg_table(db, tname)
        db.executemany(
            f'INSERT INTO "{tname}" VALUES(?, ?, 1, ?, 1, ?, 2, "", ?, NULL, 0, 0);',
            [
                (i, 5000 + i, i, 1710000000 + i, f"concurrent milestone update number {i:03d}")
                for i in range(1, 121)
            ],
        )
        db.commit()

    reader = HistoryReader(db_root)
    idx = MultimodalIndex(db_root)
    idx._ensure_schema()

    # Verify WAL journal mode is enabled
    with contextlib.closing(sqlite3.connect(idx.index_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

    errors: List[BaseException] = []
    search_results: List[Dict[str, Any]] = []
    msg_reads: List[int] = []

    def _run_indexer() -> None:
        try:
            res = idx.index_chats(reader, batch_size=5)
            assert res["status"] == "ok"
        except BaseException as exc:
            errors.append(exc)

    def _run_searcher() -> None:
        try:
            for _ in range(30):
                r = idx.search("milestone", kind="chat", limit=10)
                assert "error" not in r
                search_results.append(r)
                st = idx.stats()
                assert "error" not in st
        except BaseException as exc:
            errors.append(exc)

    def _run_reader() -> None:
        try:
            for _ in range(25):
                res = reader.get_messages("wxid_alice", limit=5, offset=0)
                msg_reads.append(res["count"])
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [
            pool.submit(_run_indexer),
            pool.submit(_run_indexer),
            pool.submit(_run_searcher),
            pool.submit(_run_searcher),
            pool.submit(_run_reader),
        ]
        for f in futs:
            f.result()

    assert not errors
    assert len(search_results) == 60
    assert all(cnt == 5 for cnt in msg_reads)
    assert idx.stats()["by_kind"]["chat"] == 120

    # Verify monotonic cursor guard prevents a slower writer from regressing index_cursors
    scope = f"chat:{tname}"
    with contextlib.closing(idx._connect_rw()) as conn:
        before = conn.execute(
            "SELECT last_create_time, last_local_id FROM index_cursors WHERE scope = ?;",
            (scope,),
        ).fetchone()
        assert tuple(before) == (1710000120, 120)

        # Older timestamp and same timestamp with smaller local_id must NOT regress
        idx._advance_cursor_monotonic(conn, scope, 1710000050, 999)
        idx._advance_cursor_monotonic(conn, scope, 1710000120, 50)
        conn.commit()
        after_stale = conn.execute(
            "SELECT last_create_time, last_local_id FROM index_cursors WHERE scope = ?;",
            (scope,),
        ).fetchone()
        assert tuple(after_stale) == (1710000120, 120)

        # Strictly newer cursor advances cleanly
        idx._advance_cursor_monotonic(conn, scope, 1710000120, 121)
        conn.commit()
        after_newer = conn.execute(
            "SELECT last_create_time, last_local_id FROM index_cursors WHERE scope = ?;",
            (scope,),
        ).fetchone()
        assert tuple(after_newer) == (1710000120, 121)

    reader.shards.close()


def test_sender_resolver_concurrent_resolve_and_reload_never_returns_raw_id(tmp_path: Path) -> None:
    """Concurrent reload() and resolve() never expose cleared caches or raw numeric sender IDs."""
    db_root = tmp_path / "decrypted"
    (db_root / "contact").mkdir(parents=True)
    (db_root / "message").mkdir(parents=True)

    with contextlib.closing(sqlite3.connect(db_root / "contact" / "contact.db")) as db:
        db.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        db.execute("INSERT INTO contact VALUES(1, 'wxid_alice', 'a', 'Alice Boss', 'Alice');")
        db.commit()

    with contextlib.closing(sqlite3.connect(db_root / "message" / "message_0.db")) as db:
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
        db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
        db.commit()

    resolver = SenderResolver(db_root)
    resolver.reload()

    stop = threading.Event()
    errors: List[BaseException] = []
    bad_results: List[tuple[str, str]] = []

    def _reloader() -> None:
        try:
            for _ in range(80):
                resolver.reload()
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    def _resolver() -> None:
        try:
            while not stop.is_set():
                wxid, disp = resolver.resolve("main", 1)
                if wxid != "wxid_alice" or disp != "Alice Boss":
                    bad_results.append((wxid, disp))
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(_reloader)] + [pool.submit(_resolver) for _ in range(4)]
        for f in futs:
            f.result()

    assert not errors
    assert bad_results == []


def test_recall_archive_concurrent_scan_and_reads(tmp_path: Path) -> None:
    """Concurrent RecallArchive.scan(), list_recalls(), and get_recall_stats() stay consistent without races."""
    state_lock = threading.Lock()
    sessions = [f"room_{i}@chatroom" for i in range(6)]
    messages_by_sess: Dict[str, List[Dict[str, Any]]] = {
        s: [
            {"server_id": idx * 100 + 1, "sender": "wxid_alice", "sender_wxid": "wxid_alice", "content": f"msg 1 in {s}", "create_time": 1000, "type": 1},
            {"server_id": idx * 100 + 2, "sender": "wxid_bob", "sender_wxid": "wxid_bob", "content": f"msg 2 in {s}", "create_time": 1010, "type": 1},
        ]
        for idx, s in enumerate(sessions, start=1)
    }

    class _ThreadSafeMockReader:
        def list_chats(self) -> List[Dict[str, Any]]:
            return [{"username": s} for s in sessions]

        def get_messages(self, session: str, limit: int = 1000, latest: bool = True) -> Dict[str, Any]:
            with state_lock:
                return {"messages": [dict(m) for m in messages_by_sess.get(session, [])]}

    reader = _ThreadSafeMockReader()
    archive = RecallArchive(tmp_path, archive_path=tmp_path / "recalls.sqlite", reader=reader)
    for s in sessions:
        archive.index_current_messages(s)

    # Simulate recalling message #2 in every session while multiple threads scan and read concurrently
    with state_lock:
        for idx, s in enumerate(sessions, start=1):
            messages_by_sess[s] = [
                messages_by_sess[s][0],
                {
                    "server_id": idx * 100 + 99,
                    "sender": "system",
                    "content": f"<sysmsg type=\"revokemsg\"><revokemsg><session>{s}</session><newmsgid>{idx * 100 + 2}</newmsgid><replacemsg>recalled</replacemsg></revokemsg></sysmsg>",
                    "create_time": 1020,
                    "type": 10002,
                },
            ]

    errors: List[BaseException] = []

    def _scanner() -> None:
        try:
            for _ in range(10):
                archive.scan()
                time.sleep(0.001)
        except BaseException as exc:
            errors.append(exc)

    def _reader() -> None:
        try:
            for _ in range(25):
                archive.list_recalls(limit=50, compact=True)
                archive.get_recall_stats()
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_scanner) for _ in range(3)] + [pool.submit(_reader) for _ in range(3)]
        for f in futs:
            f.result()

    assert not errors
    stats = archive.get_recall_stats()
    assert stats["total"] == len(sessions)
    recalls = archive.list_recalls(limit=50, compact=True)
    assert len(recalls) == len(sessions)
    assert len({r["server_id"] for r in recalls}) == len(sessions)


def test_prompt_group_digest_filters_excluded_contact_messages_in_allowed_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """prompt_group_digest strips messages from excluded contacts inside an allowed group."""
    db_dir, cfg = _make_base_storage(tmp_path)
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)

    t_team = md5_table("team_work@chatroom")
    with contextlib.closing(sqlite3.connect(db_dir / "message" / "message_0.db")) as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INTEGER);")
        mdb.execute("INSERT INTO TimeStamp VALUES(1710000100);")
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.executemany(
            "INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(?, ?, 1);",
            [
                (1, "wxid_alice"),
                (2, "wxid_bob"),
                (3, "wxid_test_hidden"),
            ],
        )
        _create_msg_table(mdb, t_team)
        mdb.executemany(
            f'INSERT INTO "{t_team}" VALUES(?, ?, 1, ?, ?, ?, 2, "", ?, NULL, 0, 0);',
            [
                (1, 901, 1, 1, 1710000110, "Visible roadmap decision from Alice"),
                (2, 902, 2, 3, 1710000120, "LEAKED private note from excluded contact"),
                (3, 903, 3, 2, 1710000130, "Visible follow-up action from Bob"),
            ],
        )
        mdb.commit()

    reader = HistoryReader(db_dir)
    try:
        server = create_mcp_server(config=cfg, reader=reader)

        async def _get_digest() -> str:
            res = await server.get_prompt("group_digest", {"group": "Team Room", "limit": "20"})
            return res.messages[0].content.text

        digest_text = asyncio.run(_get_digest())
        assert "Visible roadmap decision from Alice" in digest_text
        assert "Visible follow-up action from Bob" in digest_text
        assert "LEAKED private note from excluded contact" not in digest_text
        assert "Secret Person" not in digest_text
    finally:
        reader.shards.close()


def test_cli_find_json_enforces_privacy_scope_index_and_nested_favorites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI `find --json` enforces canonical is_index_hit_visible and nested filter_favorite."""
    db_dir, _cfg = _make_base_storage(tmp_path)
    # Add a contact-only user excluded solely by contact.db tag ('classified')
    with contextlib.closing(sqlite3.connect(db_dir / "contact" / "contact.db")) as cdb:
        cdb.execute(
            "INSERT INTO contact VALUES(6, 'wxid_tagged_only', 'tagged_only_a', 'Tagged Only', 'TagNick', 'classified');"
        )
        cdb.commit()

    # Seed multimodal index with visible hit + hidden contact hit (via metadata.from_name)
    # + tag-excluded contact hit (via contact.db tags, never in session.db)
    idx = MultimodalIndex(db_dir)
    idx._ensure_schema()
    with contextlib.closing(sqlite3.connect(idx.index_path)) as ic:
        idx._upsert_entry(
            ic,
            doc_key="fav:visible_plan",
            source_kind="favorite",
            session="wxid_alice",
            source_id="f1",
            title="LaunchAudit Visible Index",
            text="LaunchAudit visible summary",
            created_at=1710000200,
            backend="test",
            metadata={"from_user": "wxid_alice", "from_name": "Alice Boss"},
        )
        idx._upsert_entry(
            ic,
            doc_key="fav:hidden_by_name",
            source_kind="favorite",
            session="",
            source_id="f2",
            title="LaunchAudit Hidden Name Index",
            text="LaunchAudit hidden summary",
            created_at=1710000201,
            backend="test",
            metadata={"from_name": "Secret Person"},
        )
        idx._upsert_entry(
            ic,
            doc_key="fav:hidden_by_tag",
            source_kind="favorite",
            session="",
            source_id="f3",
            title="LaunchAudit Tagged Contact Index",
            text="LaunchAudit tagged summary",
            created_at=1710000202,
            backend="test",
            metadata={"from_user": "wxid_tagged_only", "from_name": "Tagged Only"},
        )
        ic.commit()

    # Seed favorite.db so FavoritesReader.available() is True, and supply nested items
    # (outer author is allowed Alice, nested item is from excluded wxid_test_hidden)
    with contextlib.closing(sqlite3.connect(db_dir / "favorite" / "favorite.db")) as fdb:
        fdb.execute(
            "CREATE TABLE fav_db_item(local_id INT, server_id INT, type INT, update_time INT, fromusr TEXT, realchatname TEXT, source_id TEXT, content TEXT);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(1, 701, 1, 1710000200, 'wxid_alice', 'wxid_alice', 's1', '<favitem><title>LaunchAudit Allowed Fav</title></favitem>');"
        )
        fdb.commit()

    fake_favorites = [
        {
            "local_id": 1,
            "from_user": "wxid_alice",
            "from_name": "Alice Boss",
            "chat": "wxid_alice",
            "chat_name": "Alice Boss",
            "title": "LaunchAudit Allowed Fav",
            "description": "Clean favorite note",
            "items": [{"title": "Sub note", "from_user": "wxid_bob", "from_name": "Bob Dev"}],
        },
        {
            "local_id": 2,
            "from_user": "wxid_alice",
            "from_name": "Alice Boss",
            "chat": "team_work@chatroom",
            "chat_name": "Team Room",
            "title": "LaunchAudit Nested Excluded Fav",
            "description": "Forwarded bundle containing excluded contact",
            "items": [
                {
                    "title": "Secret sub-item",
                    "from_user": "wxid_test_hidden",
                    "from_name": "Secret Person",
                }
            ],
        },
        {
            "local_id": 3,
            "from_user": "wxid_alice",
            "from_name": "Alice Boss",
            "chat": "wxid_alice",
            "chat_name": "Alice Boss",
            "title": "LaunchAudit Quoted Excluded Fav",
            "description": "Reply note",
            "quoted": {"sender_wxid": "wxid_test_hidden", "sender": "Secret Person", "content": "secret quote"},
            "items": [],
        },
    ]

    monkeypatch.setenv("WECHAT_EXCLUDED_CONTACTS", "wxid_test_hidden")
    monkeypatch.setenv("WECHAT_EXCLUDED_GROUPS", "secret_ops@chatroom")
    monkeypatch.setenv("WECHAT_EXCLUDED_TAGS", "classified")

    with patch(
        "wechat_mcp.db.favorites.FavoritesReader.search_favorites",
        return_value={"favorites": fake_favorites, "total": len(fake_favorites)},
    ):
        res = CliRunner().invoke(
            cli_main,
            ["find", "LaunchAudit", "--db-dir", str(db_dir), "--json"],
        )

    assert res.exit_code == 0, res.output
    data = json.loads(res.output)

    idx_titles = [h["title"] for h in data["index"]]
    assert idx_titles == ["LaunchAudit Visible Index"]

    fav_titles = [f["title"] for f in data["favorites"]]
    assert "LaunchAudit Allowed Fav" in fav_titles
    assert "LaunchAudit Nested Excluded Fav" not in fav_titles
    quoted_fav = next(f for f in data["favorites"] if f["title"] == "LaunchAudit Quoted Excluded Fav")
    assert "quoted" not in quoted_fav
